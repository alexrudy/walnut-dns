//! What a signed zone says beyond its records: proofs, referrals, and where DS comes from.
//!
//! `dnssec_interop` has independent validators check these; the tests here need no tools.
#![cfg(feature = "__dnssec")]

use walnut_dns::authority::{DnsSecZone, Lookup as _, LookupOptions, NxProofKind, Records as _};
use walnut_dns::database::{DnsKey, KeyRole, SqliteStore};
use walnut_dns::lookup::QueryLookup;
use walnut_dns::server::ValidateLookupLayer;
use walnut_dns::{Catalog, catalog::CatalogManager as _, catalog::InMemoryStore};
use walnut_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use walnut_proto::rr::rdata::{A, NS, SOA};
use walnut_proto::rr::{Name, RData, Record, RecordType, SerialNumber, Zone, ZoneType};

fn name(name: &str) -> Name {
    name.parse().unwrap()
}

fn zone(origin: &str, records: &[(&str, RData)]) -> Zone {
    let soa = SOA::new(
        name(&format!("ns.{origin}")),
        name(&format!("admin.{origin}")),
        1,
        3600,
        600,
        86400,
        300,
    );
    let mut zone = Zone::empty(
        name(origin),
        Record::from_rdata(name(origin), 3600.into(), soa),
        ZoneType::Primary,
        true,
    );
    for (owner, rdata) in records {
        let record = Record::from_rdata(name(owner), 300.into(), rdata.clone());
        zone.upsert(record, SerialNumber::from(1)).unwrap();
    }
    zone
}

fn signed(zone: Zone, kind: NxProofKind) -> Zone {
    let mut authority = DnsSecZone::new(zone);
    authority.set_nx_proof_kind(Some(kind));
    let signer = DnsKey::generate(KeyRole::Combined)
        .unwrap()
        .signer(authority.as_ref().name().clone())
        .unwrap();
    authority.add_zone_signing_key(signer).unwrap();
    authority.secure_zone().unwrap();
    authority.as_ref().clone()
}

fn a() -> RData {
    RData::A(A::new(192, 0, 2, 1))
}

async fn owners(zone: &Zone, owner: &str, record_type: RecordType) -> Vec<Name> {
    zone.denial_of_existence(&name(owner), record_type, LookupOptions::for_dnssec(true))
        .await
        .iter()
        .map(|rrset| rrset.name().clone())
        .collect()
}

#[tokio::test]
async fn nsec_proofs_name_the_records_around_what_is_missing() {
    let zone = signed(
        zone(
            "example.com.",
            &[
                ("a.example.com.", a()),
                ("host.ent.example.com.", a()),
                ("z.example.com.", a()),
            ],
        ),
        NxProofKind::Nsec,
    );
    let missing = owners(&zone, "m.example.com.", RecordType::A).await;
    // The name is covered by one record, and `*.example.com` by the apex.
    assert_eq!(
        missing,
        [name("host.ent.example.com."), name("example.com.")]
    );

    // Past the last name, the chain wraps around.
    let after = owners(&zone, "zz.example.com.", RecordType::A).await;
    assert_eq!(after, [name("z.example.com."), name("example.com.")]);

    let no_data = owners(&zone, "a.example.com.", RecordType::TXT).await;
    assert_eq!(no_data, [name("a.example.com.")]);

    // An empty non-terminal has no record: the one before it covers it.
    let empty = owners(&zone, "ent.example.com.", RecordType::A).await;
    assert_eq!(empty, [name("a.example.com.")]);
}

#[tokio::test]
async fn unsigned_zones_and_queries_without_do_get_no_proofs() {
    let unsigned = zone("example.com.", &[("www.example.com.", a())]);
    assert!(
        owners(&unsigned, "missing.example.com.", RecordType::A)
            .await
            .is_empty()
    );

    let signed = signed(unsigned, NxProofKind::Nsec);
    let proof = signed
        .denial_of_existence(
            &name("missing.example.com."),
            RecordType::A,
            LookupOptions::default(),
        )
        .await;
    assert!(proof.is_empty());
}

async fn ask(catalog: &Catalog<Zone>, owner: &str, record_type: RecordType) -> QueryLookup {
    let mut message = Message::query();
    let mut query = Query::new();
    query.set_name(name(owner)).set_query_type(record_type);
    message.add_query(query);
    catalog.lookup(message.try_into().unwrap()).await.unwrap()
}

async fn catalog(zones: &[Zone]) -> Catalog<Zone> {
    let store = SqliteStore::new_in_memory().await.unwrap();
    for zone in zones {
        store.insert(zone).await.unwrap();
    }
    Catalog::new(store)
}

#[tokio::test]
async fn ds_comes_from_the_parent_only_if_it_delegates_the_child() {
    let child = zone("child.example.com.", &[]);
    let delegating = zone(
        "example.com.",
        &[("child.example.com.", RData::NS(NS(name("ns.example.net."))))],
    );
    let response = ask(
        &catalog(&[delegating, child.clone()]).await,
        "child.example.com.",
        RecordType::DS,
    )
    .await;
    // No DS, said by the parent.
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.soa().unwrap().name(), &name("example.com."));

    // This parent has never heard of the child, and would deny that the name exists.
    let response = ask(
        &catalog(&[zone("example.com.", &[]), child]).await,
        "child.example.com.",
        RecordType::DS,
    )
    .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.soa().unwrap().name(), &name("child.example.com."));
}

#[tokio::test]
async fn proofs_are_removed_from_responses_to_queries_without_do() {
    use tower::{Layer as _, ServiceExt as _};

    let zone = signed(zone("example.com.", &[]), NxProofKind::Nsec);
    let nsec = zone
        .denial_of_existence(
            &name("missing.example.com."),
            RecordType::A,
            LookupOptions::for_dnssec(true),
        )
        .await;

    // As a cache would, answer with what was stored whether or not it was asked for.
    let inner = tower::service_fn(move |query: walnut_dns::messages::DnsQuery| {
        let mut lookup = QueryLookup::no_records(query.query().clone(), ResponseCode::NXDomain);
        lookup.records_mut().authorities = nsec
            .iter()
            .flat_map(|rrset| rrset.records(true).cloned())
            .collect();
        async move { Ok::<_, walnut_dns::authority::LookupError>(lookup) }
    });

    let mut message = Message::query();
    message.metadata.message_type = MessageType::Query;
    message.metadata.op_code = OpCode::Query;
    let mut query = Query::new();
    query.set_name(name("missing.example.com."));
    message.add_query(query);

    let response = ValidateLookupLayer::new()
        .layer(inner)
        .oneshot(message)
        .await
        .unwrap();
    assert!(
        response.authorities.is_empty(),
        "{:?}",
        response.authorities
    );
}

#[tokio::test]
async fn a_dnssec_zone_can_be_served_from_a_catalog() {
    let mut authority = DnsSecZone::new(zone("example.com.", &[("www.example.com.", a())]));
    let signer = DnsKey::generate(KeyRole::Combined)
        .unwrap()
        .signer(name("example.com."))
        .unwrap();
    authority.add_zone_signing_key(signer).unwrap();
    authority.secure_zone().unwrap();

    let store = InMemoryStore::new();
    let catalog: Catalog<DnsSecZone<Zone>> = Catalog::new(store);
    catalog.insert(authority).await.unwrap();

    let has = |records: &[Record], record_type| {
        records
            .iter()
            .any(|record| record.record_type() == record_type)
    };

    let mut message = Message::query();
    let mut query = Query::new();
    query
        .set_name(name("www.example.com."))
        .set_query_type(RecordType::A);
    message.add_query(query);
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    message.set_edns(edns);
    let response = catalog.lookup(message.clone().try_into().unwrap()).await;
    let response = response.unwrap();
    assert!(has(&response.records().answers, RecordType::A));
    assert!(has(&response.records().answers, RecordType::RRSIG));

    message.queries[0].set_name(name("missing.example.com."));
    let response = catalog.lookup(message.try_into().unwrap()).await.unwrap();
    assert_eq!(response.response_code(), ResponseCode::NXDomain);
    assert!(has(&response.records().authorities, RecordType::NSEC));
}
