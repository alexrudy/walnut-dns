//! Record editing, with record data written as it would be in a zone file.

use std::str::FromStr as _;

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{Response, StatusCode},
    response::IntoResponse,
};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
use walnut_dns::{
    ZoneInfo as _,
    authority::Records as _,
    database::{ConnectionManager, RecordPersistence, ZonePersistence},
};
use walnut_proto::{
    rr::{Name, RData, Record, RecordSet, RecordType, RrKey, SerialNumber, Zone, ZoneID},
    serialize::binary::BinEncodable as _,
};

use crate::{
    signing::{Signing, is_generated},
    zone::connected,
};

/// A record as shown to, and edited by, a person.
#[derive(Debug, Serialize)]
struct RecordView {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    ttl: u32,
    data: String,
    /// False when `data` can't be parsed back into the same record.
    editable: bool,
    /// True for a record made by DNSSEC signing, which can't be changed or removed.
    generated: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecordInput {
    /// Absolute (`www.example.com.`), relative (`www`), or `@` for the zone itself.
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    ttl: u32,
    data: String,
}

/// Every record with one name and type.
#[derive(Debug, Deserialize)]
pub(crate) struct SetInput {
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    /// Required unless `data` is empty.
    ttl: Option<u32>,
    /// One entry per record. An empty list deletes the set.
    data: Vec<String>,
}

/// One atomic change to a zone: either `remove` and/or `add` single records
/// (both at once edits a record), or `replace` a whole record set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    remove: Option<String>,
    add: Option<RecordInput>,
    replace: Option<SetInput>,
}

pub(crate) type Rejection = (StatusCode, String);

fn invalid(message: impl Into<String>) -> Rejection {
    (StatusCode::BAD_REQUEST, message.into())
}

pub(crate) fn conflict(message: impl Into<String>) -> Rejection {
    (StatusCode::CONFLICT, message.into())
}

/// Zone file representation of record data.
pub(crate) fn to_text(rdata: &RData) -> String {
    match rdata {
        // `Display` runs the strings together, so quote each one.
        RData::TXT(txt) => txt
            .txt_data
            .iter()
            .map(|bytes| {
                let text = String::from_utf8_lossy(bytes);
                format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
            })
            .collect::<Vec<_>>()
            .join(" "),
        // OPT has no text form, and formatting it is an error.
        RData::OPT(_) => String::new(),
        other => other.to_string(),
    }
}

fn view(record: &Record, generated: bool) -> RecordView {
    let data = to_text(record.rdata());
    let editable = !generated
        && RData::try_from_str(record.record_type(), &data)
            .is_ok_and(|parsed| &parsed == record.rdata());

    RecordView {
        id: record.id().to_string(),
        name: record.name().to_string(),
        record_type: record.record_type().to_string(),
        ttl: record.ttl().into(),
        data,
        editable,
        generated,
    }
}

/// Resolve a record's name and type within the zone.
fn parse_key(zone: &Zone, name: &str, record_type: &str) -> Result<(Name, RecordType), Rejection> {
    let origin = zone.name();
    let name = match name.trim() {
        "" => return Err(invalid("A name is required (use @ for the zone itself)")),
        "@" => origin.clone(),
        name => {
            let name = Name::from_str(name).map_err(|e| invalid(format!("Bad name: {e}")))?;
            if name.is_fqdn() {
                name
            } else {
                name.append_domain(origin)
                    .map_err(|e| invalid(format!("Bad name: {e}")))?
            }
        }
    };
    if !origin.zone_of(&name) {
        return Err(invalid(format!("{name} is not inside {origin}")));
    }

    let record_type = RecordType::from_str(&record_type.trim().to_ascii_uppercase())
        .map_err(|_| invalid(format!("Unknown record type: {record_type}")))?;
    if record_type == RecordType::SOA && &name != origin {
        return Err(invalid("An SOA record belongs at the zone itself"));
    }
    Ok((name, record_type))
}

fn parse_record(
    zone: &Zone,
    name: Name,
    record_type: RecordType,
    ttl: u32,
    data: &str,
) -> Result<Record, Rejection> {
    let rdata = RData::try_from_str_with_origin(record_type, data.trim(), Some(zone.name()))
        .map_err(|e| invalid(format!("Bad {record_type} data: {e}")))?;
    rdata
        .to_bytes()
        .map_err(|e| invalid(format!("Bad {record_type} data: {e}")))?;

    let mut record = Record::from_rdata(name, ttl.into(), rdata);
    record.dns_class = zone.dns_class;
    Ok(record)
}

/// Take a record out of the zone, returning it.
fn take(zone: &mut Zone, id: &str) -> Option<Record> {
    let (key, found) = zone.records.iter().find_map(|(key, set)| {
        let record = set.records(false).find(|r| r.id().to_string() == id)?;
        Some((key.clone(), record.clone()))
    })?;

    // Rebuild the set, since `RecordSet::remove` refuses some records we need to replace.
    let set: RecordSet = zone.records.remove(&key)?;
    for record in set.into_records().filter(|r| r.id() != found.id()) {
        zone.upsert(record, SerialNumber::ZERO)
            .expect("record came from this zone");
    }
    Some(found)
}

/// Add a record, refusing anything that would silently replace or drop one.
/// `serial` is the zone's serial from before this change.
fn insert(zone: &mut Zone, mut record: Record, serial: SerialNumber) -> Result<(), Rejection> {
    let record_type = record.record_type();
    if let Some(set) = zone.records.get(&record.rrkey()) {
        if set.records(false).any(|r| r.rdata() == record.rdata()) {
            return Err(conflict("That record already exists"));
        }
        // These would silently replace the existing record.
        if matches!(
            record_type,
            RecordType::SOA | RecordType::CNAME | RecordType::ANAME
        ) {
            return Err(conflict(format!(
                "Only one {record_type} record is allowed"
            )));
        }
    }

    if let RData::SOA(soa) = &mut record.rdata {
        let mut next = serial;
        next.increment();
        // Keep a larger serial if one was typed in.
        if SerialNumber::from(soa.serial) <= next {
            soa.serial = next.get();
        }
    }

    let added = zone
        .upsert(record, serial)
        .expect("record was built for this zone");
    if !added {
        return Err(conflict("A CNAME can't share a name with other records"));
    }
    Ok(())
}

/// Replace a whole record set, returning whether anything changed.
fn replace_set(zone: &mut Zone, input: SetInput, serial: SerialNumber) -> Result<bool, Rejection> {
    let (name, record_type) = parse_key(zone, &input.name, &input.record_type)?;
    let records = input
        .data
        .iter()
        .map(|data| {
            let ttl = input.ttl.ok_or_else(|| invalid("A TTL is required"))?;
            parse_record(zone, name.clone(), record_type, ttl, data)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let old: Vec<Record> = zone
        .records
        .remove(&RrKey::new(name, record_type))
        .map(|set| set.into_records().collect())
        .unwrap_or_default();

    // Sending the same set again shouldn't move the serial.
    let unchanged = old.len() == records.len()
        && records.iter().all(|new| {
            old.iter()
                .any(|o| o.rdata() == new.rdata() && o.ttl() == new.ttl())
        });
    if unchanged {
        for record in old {
            zone.upsert(record, serial)
                .expect("record came from this zone");
        }
        return Ok(false);
    }

    for mut record in records {
        // Records which stay in the set keep their expiry.
        let previous = old.iter().find(|o| o.rdata() == record.rdata());
        if let Some(expires) = previous.and_then(|o| o.expires()) {
            record.set_expires(expires);
        }
        insert(zone, record, serial)?;
    }
    Ok(true)
}

/// Remove and/or add a single record.
fn change_one(
    zone: &mut Zone,
    remove: Option<String>,
    add: Option<RecordInput>,
    serial: SerialNumber,
) -> Result<(), Rejection> {
    let removed = match &remove {
        Some(id) => Some(take(zone, id).ok_or((
            StatusCode::NOT_FOUND,
            "That record no longer exists".to_string(),
        ))?),
        None => None,
    };

    if let Some(input) = add {
        let (name, record_type) = parse_key(zone, &input.name, &input.record_type)?;
        let mut record = parse_record(zone, name, record_type, input.ttl, &input.data)?;

        // A change to an expiring record keeps its expiry.
        if let Some(expires) = removed.as_ref().and_then(|r| r.expires()) {
            record.set_expires(expires);
        }
        insert(zone, record, serial)?;
    }
    Ok(())
}

/// Refuse to change records which signing would put back as they were.
fn check_generated(zone: &Zone, change: &Change) -> Result<(), Rejection> {
    let removed = change.remove.as_ref().and_then(|id| {
        zone.records
            .iter()
            .find(|(_, set)| set.records(false).any(|r| r.id().to_string() == *id))
            .map(|(key, _)| (key.name.clone(), key.record_type))
    });
    let added = change.add.as_ref().map(|r| (&r.name, &r.record_type));
    let replaced = change.replace.as_ref().map(|r| (&r.name, &r.record_type));
    let written = added
        .into_iter()
        .chain(replaced)
        .map(|(name, record_type)| parse_key(zone, name, record_type))
        .collect::<Result<Vec<_>, _>>()?;

    for (name, record_type) in written.into_iter().chain(removed) {
        if is_generated(zone.name(), &name, record_type) {
            return Err(conflict(format!(
                "This zone is signed with DNSSEC, which manages its {record_type} records"
            )));
        }
    }
    Ok(())
}

/// Apply a change, returning whether it made any difference.
fn apply(zone: &mut Zone, change: Change) -> Result<bool, Rejection> {
    let apex = zone.name().clone();
    let soa_key = RrKey::new(apex.clone(), RecordType::SOA);
    let ns_key = RrKey::new(apex, RecordType::NS);
    let had_soa = zone.records.contains_key(&soa_key);
    let had_ns = zone.records.contains_key(&ns_key);
    let serial = zone.serial();

    match change {
        Change {
            remove: None,
            add: None,
            replace: Some(set),
        } => {
            if !replace_set(zone, set, serial)? {
                return Ok(false);
            }
        }
        Change {
            remove,
            add,
            replace: None,
        } if remove.is_some() || add.is_some() => change_one(zone, remove, add, serial)?,
        _ => return Err(invalid("Send either `replace`, or `remove` and/or `add`")),
    }

    if had_soa && !zone.records.contains_key(&soa_key) {
        return Err(conflict("The zone's SOA record can't be removed"));
    }
    if had_ns && !zone.records.contains_key(&ns_key) {
        return Err(conflict("The zone needs at least one NS record"));
    }

    // Secondaries only notice a change if the serial moves. A new SOA has
    // already moved it.
    if zone.serial() == serial {
        zone.increment_soa_serial();
    }
    Ok(true)
}

pub(crate) async fn list_records(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
) -> Result<impl IntoResponse, Response<Body>> {
    let (zone, signed) = connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zones = ZonePersistence::new(&tx);
        Ok((zones.get(id)?, zones.is_signed_here(id)?))
    })
    .await?;
    let records: Vec<_> = zone
        .records
        .values()
        .flat_map(|set| set.records(false))
        .map(|record| {
            let generated =
                signed && is_generated(zone.name(), record.name(), record.record_type());
            view(record, generated)
        })
        .collect();
    Ok(Json(records))
}

pub(crate) async fn change_record(
    State(manager): State<ConnectionManager>,
    State(signing): State<Signing>,
    Path(id): Path<ZoneID>,
    Json(change): Json<Change>,
) -> Result<impl IntoResponse, Response<Body>> {
    let result = connected(manager, move |conn| {
        // The whole zone is written back, so nothing else may write once it's read.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let zones = ZonePersistence::new(&tx);
        let mut zone = zones.get(id)?;
        if zones.is_signed_here(id)?
            && let Err(rejection) = check_generated(&zone, &change)
        {
            return Ok(Err(rejection));
        }
        match apply(&mut zone, change) {
            Ok(true) => (),
            // `apply` may have dropped signatures, so leave the stored zone alone.
            Ok(false) => return Ok(Ok(())),
            Err(rejection) => return Ok(Err(rejection)),
        }
        // `upsert` leaves stored records alone when the zone has none.
        if zone.is_empty() {
            RecordPersistence::new(&tx).delete_records_for_zone(&zone)?;
        }
        zones.upsert(&zone)?;
        if let Err(rejection) = signing.sign(&tx, id)? {
            return Ok(Err(rejection));
        }
        tx.commit()?;
        Ok(Ok(()))
    })
    .await?;

    Ok(match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(rejection) => rejection.into_response(),
    })
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::Request};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use walnut_proto::rr::{ZoneType, rdata};

    use super::*;

    struct Api {
        _dir: tempfile::TempDir,
        manager: ConnectionManager,
        router: Router,
        id: ZoneID,
    }

    impl Api {
        async fn new() -> Self {
            Self::with_signing(Signing::default()).await
        }

        async fn with_signing(signing: Signing) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test.db");
            let manager = crate::connect(path.to_str().unwrap()).await.unwrap();

            let name = Name::from_str("example.com.").unwrap();
            let soa = rdata::SOA::new(name.clone(), name.clone(), 1, 3600, 600, 86400, 60);
            let soa = Record::from_rdata(name.clone(), 60.into(), soa);
            let zone = Zone::empty(name, soa, ZoneType::Primary, false);
            let id = zone.id();
            connected(manager.clone(), move |conn| {
                ZonePersistence::new(conn).upsert(&zone)
            })
            .await
            .unwrap();

            Self {
                _dir: dir,
                manager: manager.clone(),
                router: crate::zone::router().with_state(crate::ZoneState { manager, signing }),
                id,
            }
        }

        async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, String) {
            let request = Request::builder()
                .method(method)
                .uri(format!("/{}{path}", self.id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = self.router.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8(bytes.to_vec()).unwrap())
        }

        async fn change(&self, body: Value) -> StatusCode {
            self.call("POST", "/records", body).await.0
        }

        async fn add(&self, name: &str, record_type: &str, data: &str) -> StatusCode {
            self.change(json!({ "add": input(name, record_type, data) }))
                .await
        }

        async fn records(&self) -> Vec<Value> {
            let (status, body) = self.call("GET", "/records", Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_str(&body).unwrap()
        }

        async fn find(&self, record_type: &str) -> Vec<Value> {
            let records = self.records().await;
            records
                .into_iter()
                .filter(|r| r["type"] == record_type)
                .collect()
        }

        async fn serial(&self) -> u32 {
            let data = self.find("SOA").await[0]["data"].clone();
            data.as_str()
                .unwrap()
                .split(' ')
                .nth(2)
                .unwrap()
                .parse()
                .unwrap()
        }
    }

    fn input(name: &str, record_type: &str, data: &str) -> Value {
        json!({ "name": name, "type": record_type, "ttl": 300, "data": data })
    }

    #[tokio::test]
    async fn adds_edits_and_removes_records() {
        let api = Api::new().await;

        assert_eq!(
            api.add("www", "A", "192.0.2.1").await,
            StatusCode::NO_CONTENT
        );
        let a = api.find("A").await;
        assert_eq!(a[0]["name"], "www.example.com.");
        assert_eq!(api.serial().await, 2);

        let status = api
            .change(json!({ "remove": a[0]["id"], "add": input("www", "A", "192.0.2.2") }))
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let a = api.find("A").await;
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["data"], "192.0.2.2");

        let status = api.change(json!({ "remove": a[0]["id"] })).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(api.find("A").await.is_empty());
        assert_eq!(api.serial().await, 4);
    }

    #[tokio::test]
    async fn common_types_can_be_edited() {
        let api = Api::new().await;
        for (record_type, data) in [
            ("A", "192.0.2.1"),
            ("AAAA", "2001:db8::1"),
            ("MX", "10 mail"),
            ("NS", "ns1"),
            ("SRV", "1 2 443 host"),
            ("TXT", r#""v=spf1 -all" "say \"hi\"""#),
            ("CAA", r#"0 issue "ca.example.net""#),
        ] {
            let status = api.add("@", record_type, data).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{record_type}");
        }
        for record in api.records().await {
            assert_eq!(record["editable"], true, "{record}");
        }
        assert_eq!(api.find("MX").await[0]["data"], "10 mail.example.com.");
    }

    #[tokio::test]
    async fn rejects_bad_changes() {
        let api = Api::new().await;
        assert_eq!(api.add("@", "NS", "ns1").await, StatusCode::NO_CONTENT);
        assert_eq!(api.add("www", "CNAME", "@").await, StatusCode::NO_CONTENT);
        let serial = api.serial().await;

        for (name, record_type, data, expected) in [
            ("a", "A", "nonsense", StatusCode::BAD_REQUEST),
            ("a.example.net.", "A", "192.0.2.1", StatusCode::BAD_REQUEST),
            ("www", "A", "192.0.2.1", StatusCode::CONFLICT),
            ("www", "CNAME", "other", StatusCode::CONFLICT),
            ("@", "NS", "ns1", StatusCode::CONFLICT),
            ("@", "SOA", "a b 9 1 1 1 1", StatusCode::CONFLICT),
        ] {
            let status = api.add(name, record_type, data).await;
            assert_eq!(status, expected, "{name} {record_type} {data}");
        }
        for record_type in ["SOA", "NS"] {
            let id = api.find(record_type).await[0]["id"].clone();
            let status = api.change(json!({ "remove": id })).await;
            assert_eq!(status, StatusCode::CONFLICT, "{record_type}");
        }
        assert_eq!(api.serial().await, serial);
        assert_eq!(api.records().await.len(), 3);
    }

    #[tokio::test]
    async fn edits_the_only_ns_and_the_soa() {
        let api = Api::new().await;
        assert_eq!(api.add("@", "NS", "ns1").await, StatusCode::NO_CONTENT);

        let ns = api.find("NS").await[0]["id"].clone();
        let status = api
            .change(json!({ "remove": ns, "add": input("@", "NS", "ns2") }))
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(api.find("NS").await[0]["data"], "ns2.example.com.");

        let serial = api.serial().await;
        let soa = api.find("SOA").await[0]["id"].clone();
        let data = "ns2 admin 1 7200 600 86400 60";
        let status = api
            .change(json!({ "remove": soa, "add": input("@", "SOA", data) }))
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(api.serial().await, serial + 1);
    }

    #[tokio::test]
    async fn patches_zone_settings() {
        let api = Api::new().await;
        let zone = async || -> Value {
            serde_json::from_str(&api.call("GET", "", Value::Null).await.1).unwrap()
        };

        let patch = json!({ "zone_type": "External", "allow_axfr": true });
        assert_eq!(api.call("PATCH", "", patch).await.0, StatusCode::NO_CONTENT);
        assert_eq!(zone().await["status"], "External");
        assert_eq!(zone().await["allow_axfr"], true);

        let patch = json!({ "zone_type": "Primary" });
        assert_eq!(api.call("PATCH", "", patch).await.0, StatusCode::NO_CONTENT);
        assert_eq!(zone().await["status"], "Active");

        let patch = json!({ "dns_class": "CH" });
        assert_eq!(api.call("PATCH", "", patch).await.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn replaces_and_deletes_record_sets() {
        let api = Api::new().await;
        let replace = async |name: &str, record_type: &str, data: &[&str]| {
            let set = json!({ "name": name, "type": record_type, "ttl": 300, "data": data });
            api.change(json!({ "replace": set })).await
        };
        let addresses = async || -> Vec<String> {
            let mut data: Vec<_> = api
                .find("A")
                .await
                .iter()
                .map(|r| r["data"].as_str().unwrap().to_owned())
                .collect();
            data.sort();
            data
        };

        let both = ["192.0.2.1", "192.0.2.2"];
        assert_eq!(replace("www", "A", &both).await, StatusCode::NO_CONTENT);
        assert_eq!(addresses().await, both);
        assert_eq!(api.serial().await, 2);

        // The same set again changes nothing.
        assert_eq!(replace("www", "A", &both).await, StatusCode::NO_CONTENT);
        assert_eq!(api.serial().await, 2);

        // One bad record leaves the whole set as it was.
        let bad = ["192.0.2.3", "nonsense"];
        assert_eq!(replace("www", "A", &bad).await, StatusCode::BAD_REQUEST);
        assert_eq!(addresses().await, both);

        let next = ["192.0.2.2", "192.0.2.3"];
        assert_eq!(replace("www", "A", &next).await, StatusCode::NO_CONTENT);
        assert_eq!(addresses().await, next);

        assert_eq!(replace("www", "A", &[]).await, StatusCode::NO_CONTENT);
        assert!(addresses().await.is_empty());
        assert_eq!(api.serial().await, 4);
        assert_eq!(replace("www", "A", &[]).await, StatusCode::NO_CONTENT);
        assert_eq!(api.serial().await, 4);
    }

    #[tokio::test]
    async fn guards_record_set_changes() {
        let api = Api::new().await;
        assert_eq!(api.add("@", "NS", "ns1").await, StatusCode::NO_CONTENT);
        let replace = async |record_type: &str, data: &[&str]| {
            let set = json!({ "name": "@", "type": record_type, "ttl": 300, "data": data });
            api.change(json!({ "replace": set })).await
        };

        assert_eq!(replace("NS", &[]).await, StatusCode::CONFLICT);
        assert_eq!(replace("SOA", &[]).await, StatusCode::CONFLICT);
        assert_eq!(replace("NS", &["a", "a"]).await, StatusCode::CONFLICT);
        assert_eq!(replace("CNAME", &["a"]).await, StatusCode::CONFLICT);
        assert_eq!(api.change(json!({})).await, StatusCode::BAD_REQUEST);
        assert_eq!(api.serial().await, 2);

        // Replacing the SOA still moves the serial forward.
        let soa = ["ns1 admin 1 7200 600 86400 60"];
        assert_eq!(replace("SOA", &soa).await, StatusCode::NO_CONTENT);
        assert_eq!(api.serial().await, 3);
        assert_eq!(replace("NS", &["ns2", "ns3"]).await, StatusCode::NO_CONTENT);
        assert_eq!(api.find("NS").await.len(), 2);
    }

    #[tokio::test]
    async fn refuses_to_edit_a_signed_zone_without_the_key() {
        let api = Api::new().await;
        let id = api.id;
        connected(api.manager.clone(), move |conn| {
            conn.execute(
                "INSERT INTO zone_dnssec (zone_id, enabled, nx_proof, sig_validity, resign_before)
                 VALUES (?1, TRUE, 1, 1209600, 604800)",
                [id],
            )
        })
        .await
        .unwrap();

        assert_eq!(api.add("www", "A", "192.0.2.1").await, StatusCode::CONFLICT);
        assert!(api.find("A").await.is_empty());
        assert_eq!(api.serial().await, 1);
    }

    #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
    mod signed {
        use std::sync::Arc;

        use walnut_dns::database::{MasterKey, ZoneSettings, ZoneSigner, immediate};
        use walnut_proto::dnssec::{Verifier as _, rdata::DNSSECRData};

        use super::*;

        fn signing(key: u8) -> Signing {
            let key = MasterKey::from_bytes(&[key; 32]).unwrap();
            Signing {
                signer: Some(ZoneSigner::new(Arc::new(key))),
            }
        }

        impl Api {
            /// An API holding master key `held`, for a zone signed using key 1.
            async fn signed(held: u8) -> Self {
                let api = Self::with_signing(signing(held)).await;
                let id = api.id;
                connected(api.manager.clone(), move |conn| {
                    let signer = signing(1).signer.unwrap();
                    let now = jiff::Timestamp::now();
                    immediate(conn, |tx| {
                        signer.enable(tx, id, ZoneSettings::default(), false, now)
                    })
                    .unwrap();
                    Ok(())
                })
                .await
                .unwrap();
                api
            }

            /// The stored zone, after checking the signature of every record set.
            async fn verified(&self) -> Zone {
                let id = self.id;
                let zone = connected(self.manager.clone(), move |conn| {
                    ZonePersistence::new(conn).get(id)
                })
                .await
                .unwrap();

                let key = RrKey::new(zone.name().clone(), RecordType::DNSKEY);
                let keys = &zone.records[&key];
                let RData::DNSSEC(DNSSECRData::DNSKEY(key)) =
                    keys.records(false).next().unwrap().rdata()
                else {
                    panic!("not a DNSKEY");
                };
                for set in zone.records.values() {
                    let rrsigs: Vec<_> = set.rrsigs().iter().collect();
                    assert_eq!(rrsigs.len(), 1, "{} {}", set.name(), set.record_type());
                    let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = rrsigs[0].rdata() else {
                        panic!("not an RRSIG");
                    };
                    key.verify_rrsig(set.name(), zone.dns_class(), rrsig, set.records(false))
                        .unwrap_or_else(|e| panic!("{} {}: {e}", set.name(), set.record_type()));
                }
                zone
            }
        }

        #[tokio::test]
        async fn edits_are_signed() {
            let api = Api::signed(1).await;
            let mut serial = api.verified().await.serial().get();
            let nsec = RrKey::new(
                Name::from_str("www.example.com.").unwrap(),
                RecordType::NSEC,
            );

            let set = |data: &[&str]| json!({ "replace": { "name": "www", "type": "A", "ttl": 300, "data": data } });
            for (change, exists) in [
                (json!({ "add": input("www", "A", "192.0.2.1") }), true),
                (set(&["192.0.2.2", "192.0.2.3"]), true),
                (set(&[]), false),
                (json!({ "add": input("www", "CNAME", "@") }), true),
            ] {
                assert_eq!(api.change(change).await, StatusCode::NO_CONTENT);
                let zone = api.verified().await;
                assert!(zone.serial().get() > serial);
                assert_eq!(zone.records.contains_key(&nsec), exists);
                serial = zone.serial().get();
            }
        }

        #[tokio::test]
        async fn an_unchanged_set_keeps_its_signatures() {
            let api = Api::signed(1).await;
            let set = json!({ "name": "www", "type": "A", "ttl": 300, "data": ["192.0.2.1"] });
            let change = json!({ "replace": set });
            assert_eq!(api.change(change.clone()).await, StatusCode::NO_CONTENT);
            let serial = api.verified().await.serial();
            assert_eq!(api.change(change).await, StatusCode::NO_CONTENT);
            assert_eq!(api.verified().await.serial(), serial);
        }

        #[tokio::test]
        async fn the_wrong_key_changes_nothing() {
            let api = Api::signed(2).await;
            let serial = api.verified().await.serial();
            let status = api.add("www", "A", "192.0.2.1").await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(api.verified().await.serial(), serial);
            assert!(api.find("A").await.is_empty());
        }

        #[tokio::test]
        async fn ttls_which_outlast_signatures_are_refused() {
            let api = Api::signed(1).await;
            let serial = api.verified().await.serial();
            let mut record = input("www", "A", "192.0.2.1");
            record["ttl"] = json!(7 * 86400);
            let (status, body) = api.call("POST", "/records", json!({ "add": record })).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(body.contains("TTL"), "{body}");
            assert_eq!(api.verified().await.serial(), serial);
            assert!(api.find("A").await.is_empty());
        }

        #[tokio::test]
        async fn generated_records_are_read_only() {
            let api = Api::signed(1).await;
            let serial = api.verified().await.serial();
            for record_type in ["DNSKEY", "NSEC"] {
                let record = api.find(record_type).await[0].clone();
                assert_eq!(record["generated"], true);
                assert_eq!(record["editable"], false);
                let status = api.change(json!({ "remove": record["id"] })).await;
                assert_eq!(status, StatusCode::CONFLICT, "{record_type}");

                let set = json!({ "name": "@", "type": record_type, "data": [] });
                let status = api.change(json!({ "replace": set })).await;
                assert_eq!(status, StatusCode::CONFLICT, "{record_type}");
            }
            assert_eq!(api.find("SOA").await[0]["generated"], false);
            assert_eq!(api.verified().await.serial(), serial);
        }

        #[tokio::test]
        async fn settings_keep_the_zone_signed() {
            let api = Api::signed(1).await;
            let patch = json!({ "zone_type": "Secondary" });
            assert_eq!(api.call("PATCH", "", patch).await.0, StatusCode::CONFLICT);
            let patch = json!({ "allow_axfr": true });
            assert_eq!(api.call("PATCH", "", patch).await.0, StatusCode::NO_CONTENT);
            assert!(api.verified().await.allow_axfr);
        }
    }
}
