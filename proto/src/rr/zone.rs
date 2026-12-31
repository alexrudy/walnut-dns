use std::{collections::BTreeMap, fs, io, path::Path};

use crate::{
    rr::{DNSClass, Name, RecordType, RrKey, rdata},
    serialize::{binary::BinEncodable as _, text::Parser},
};
use rusqlite::{ToSql, types::FromSql};
use tracing::{debug, error, info, warn};

use crate::serialize::sqlite::FromRow;

use super::{Record, SqlName, ZoneID, rr_set::RecordSet};

/// The authoratative nature of this zone.
///
/// This type exists to provide a canonical form to write to a database.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum ZoneType {
    /// This is a primary nameserver, and holds the zone files of record.
    Primary = 1,
    /// This nameserver replicates the zone files of recrod.
    Secondary = 2,
    /// This nameserver provides exteranal zone data
    External = 3,
}

impl ZoneType {
    pub fn is_authoritative(&self) -> bool {
        matches!(self, ZoneType::Primary | ZoneType::Secondary)
    }
}

impl ToSql for ZoneType {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        match self {
            ZoneType::Primary => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(1),
            )),
            ZoneType::Secondary => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(2),
            )),
            ZoneType::External => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(3),
            )),
        }
    }
}

impl FromSql for ZoneType {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        match value {
            rusqlite::types::ValueRef::Integer(1) => Ok(ZoneType::Primary),
            rusqlite::types::ValueRef::Integer(2) => Ok(ZoneType::Secondary),
            rusqlite::types::ValueRef::Integer(3) => Ok(ZoneType::External),
            rusqlite::types::ValueRef::Integer(i) => {
                Err(rusqlite::types::FromSqlError::OutOfRange(i))
            }
            _ => Err(rusqlite::types::FromSqlError::InvalidType),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum ZoneStatus {
    /// This zone is secondary or externally populated
    #[default]
    External = 0,

    /// This zone is active and available via DNS
    Active = 1,

    /// This zone is inactive, and not made available via DNS
    Inactive = 2,
}

impl ZoneStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, ZoneStatus::Active | ZoneStatus::External)
    }
}

impl FromSql for ZoneStatus {
    fn column_result(value: rusqlite::types::ValueRef) -> rusqlite::types::FromSqlResult<Self> {
        match value {
            rusqlite::types::ValueRef::Integer(0) | rusqlite::types::ValueRef::Null => {
                Ok(ZoneStatus::External)
            }
            rusqlite::types::ValueRef::Integer(1) => Ok(ZoneStatus::Active),
            rusqlite::types::ValueRef::Integer(2) => Ok(ZoneStatus::Inactive),
            rusqlite::types::ValueRef::Integer(i) => {
                Err(rusqlite::types::FromSqlError::OutOfRange(i))
            }
            _ => Err(rusqlite::types::FromSqlError::InvalidType),
        }
    }
}

impl ToSql for ZoneStatus {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        match self {
            ZoneStatus::Active => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(1),
            )),
            ZoneStatus::Inactive => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(2),
            )),
            ZoneStatus::External => Ok(rusqlite::types::ToSqlOutput::Owned(
                rusqlite::types::Value::Integer(0),
            )),
        }
    }
}

#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct ZoneMeta {
    pub id: ZoneID,
    pub status: ZoneStatus,
}

impl ZoneMeta {
    pub fn new_for_zone_type(zone_type: ZoneType) -> Self {
        Self {
            id: ZoneID::new(),
            status: match zone_type {
                ZoneType::Primary | ZoneType::Secondary => ZoneStatus::Active,
                ZoneType::External => ZoneStatus::External,
            },
        }
    }
}

impl FromRow for ZoneMeta {
    fn from_row(row: &rusqlite::Row) -> rusqlite::Result<Self> {
        let id: ZoneID = row.get("id")?;
        let status: ZoneStatus = row.get("status")?;
        Ok(Self { id, status })
    }
}

/// Represents a DNS Zone/Authority and associated records
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Zone {
    /// All the aspects of a Zone that are specific to Walnut
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub meta: ZoneMeta,

    /// The type of zone (Primary, Secondary, External)
    pub zone_type: ZoneType,

    /// The name of the zone (e.g., "example.com.")
    pub name: Name,

    /// The origin of the zone (e.g., "example.com.")
    pub origin: Name,

    /// Whether to allow zone transfers (AXFR)
    pub allow_axfr: bool,

    /// The DNS class of the zone (IN, CH, HS, NONE, ANY, OPT, Unknown)
    pub dns_class: DNSClass,

    /// The set of resource records for this zone
    #[cfg_attr(feature = "serde", serde(with = "self::serde_records"))]
    pub records: BTreeMap<RrKey, RecordSet>,
}

impl Zone {
    /// Create a new empty zone with only a SOA record
    ///
    /// Creates a new DNS zone containing only the required SOA record.
    /// Additional records can be added later using the zone's methods.
    ///
    /// # Arguments
    ///
    /// * `name` - The zone name (e.g., "example.com.")
    /// * `soa` - The Start of Authority record for this zone
    /// * `zone_type` - The type of zone (Primary, Secondary, External)
    /// * `allow_axfr` - Whether to allow zone transfers (AXFR)
    ///
    /// # Returns
    ///
    /// A new zone instance
    pub fn empty(
        name: Name,
        soa: Record<rdata::SOA>,
        zone_type: ZoneType,
        allow_axfr: bool,
    ) -> Self {
        let mut records = BTreeMap::new();
        records.insert(soa.rrkey(), RecordSet::from_record(name.clone(), soa));
        let origin = name.to_lowercase();

        Self {
            meta: ZoneMeta::new_for_zone_type(zone_type),
            zone_type,
            name,
            origin,
            allow_axfr,
            dns_class: DNSClass::IN,
            records,
        }
    }

    /// Create a zone from an iterator of record sets
    ///
    /// Creates a new DNS zone from a collection of record sets. This is useful
    /// when loading a zone from a file or database.
    ///
    /// # Arguments
    ///
    /// * `name` - The zone name
    /// * `records` - An iterator of record sets to include in the zone
    /// * `zone_type` - The type of zone (Primary, Secondary, External)
    ///
    /// # Returns
    ///
    /// A new zone instance containing the provided records
    pub fn from_rrsets(
        name: Name,
        records: impl Iterator<Item = RecordSet>,
        zone_type: ZoneType,
    ) -> Self {
        let mut rrsets = BTreeMap::new();
        for record in records {
            rrsets.insert(record.rrkey(), record);
        }
        let origin = name.to_lowercase();

        Self {
            meta: ZoneMeta::new_for_zone_type(zone_type),
            zone_type,
            name,
            origin,
            allow_axfr: false,
            dns_class: DNSClass::IN,
            records: rrsets,
        }
    }
}

impl Zone {
    /// Get the unique database identifier for this zone
    ///
    /// Returns the unique ID assigned to this zone when it was created.
    /// This ID is used internally for database operations.
    ///
    /// # Returns
    ///
    /// The unique zone identifier
    pub fn id(&self) -> ZoneID {
        self.meta.id
    }

    /// Get the status of this zone
    ///
    /// Returns the current status of this zone.
    ///
    /// # Returns
    ///
    /// The zone status
    pub fn status(&self) -> ZoneStatus {
        self.meta.status
    }

    /// Get the name of this zone
    ///
    /// Returns the fully qualified domain name that this zone is authoritative for.
    ///
    /// # Returns
    ///
    /// A reference to the zone name
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Get the type of this zone
    ///
    /// Returns whether this zone is Primary (authoritative), Secondary (slave),
    /// or External (forwarding).
    ///
    /// # Returns
    ///
    /// The zone type
    pub fn zone_type(&self) -> ZoneType {
        self.zone_type
    }

    /// Check if zone transfers are allowed
    ///
    /// Returns whether this zone permits AXFR (zone transfer) requests.
    ///
    /// # Returns
    ///
    /// `true` if zone transfers are allowed
    pub fn allow_axfr(&self) -> bool {
        self.allow_axfr
    }

    /// Set whether to allow zone transfers
    ///
    /// Enables or disables AXFR (zone transfer) requests for this zone.
    ///
    /// # Arguments
    ///
    /// * `allow_axfr` - Whether to allow zone transfers
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_allow_axfr(&mut self, allow_axfr: bool) -> &mut Self {
        self.allow_axfr = allow_axfr;
        self
    }

    /// Set the DNS class of this zone
    ///
    /// Updates the DNS class (typically IN for Internet) for this zone.
    ///
    /// # Arguments
    ///
    /// * `dns_class` - The new DNS class
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_dns_class(&mut self, dns_class: DNSClass) -> &mut Self {
        self.dns_class = dns_class;
        self
    }

    /// Get an iterator over all records in this zone
    ///
    /// Returns an iterator that yields all DNS records in the zone,
    /// including signed records (with RRSIG signatures).
    ///
    /// # Returns
    ///
    /// An iterator over all records in the zone
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records
            .values()
            .flat_map(|rrset| rrset.signed_records())
    }

    /// Replace a record set in this zone
    ///
    /// Replaces an existing record set with a new one, or inserts the new
    /// record set if no matching one exists.
    ///
    /// # Arguments
    ///
    /// * `rrset` - The record set to insert or replace
    ///
    /// # Returns
    ///
    /// The previously existing record set, or None if this is a new insertion
    pub fn replace(&mut self, rrset: RecordSet) -> Option<RecordSet> {
        let key = rrset.rrkey();
        self.records.insert(key, rrset)
    }

    /// Check if this zone is empty
    ///
    /// Returns true if the zone contains no record sets. Note that a zone
    /// with only a SOA record is not considered empty.
    ///
    /// # Returns
    ///
    /// `true` if the zone contains no record sets
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Attach an RRSIG record to the RRset which it covers.
    ///
    /// Signatures are held with the records they sign, never as an RRset of their own.
    /// Since changing an RRset discards its signatures, add them after the records.
    ///
    /// Returns `false` if the signature was not added, because the zone has no records
    /// for it to cover, or because it is already attached.
    pub fn attach_rrsig(&mut self, rrsig: Record) -> bool {
        attach_rrsig(&mut self.records, rrsig)
    }
}

fn attach_rrsig(records: &mut BTreeMap<RrKey, RecordSet>, rrsig: Record) -> bool {
    // The type covered is the first field of the RDATA (RFC 4034 section 3.1). Reading it
    // from the wire form works whether or not DNSSEC support is compiled in.
    let covered = match rrsig.rdata().to_bytes().as_deref() {
        Ok(&[high, low, ..]) => RecordType::from(u16::from_be_bytes([high, low])),
        _ => {
            warn!(name = %rrsig.name(), "ignoring malformed RRSIG");
            return false;
        }
    };

    let key = RrKey::new(rrsig.name().clone(), covered);
    let Some(rrset) = records.get_mut(&key).filter(|rrset| !rrset.is_empty()) else {
        warn!(name = %rrsig.name(), %covered, "ignoring RRSIG which covers no records");
        return false;
    };

    if rrset
        .rrsigs()
        .iter()
        .any(|existing| existing.rdata() == rrsig.rdata())
    {
        return false;
    }

    rrset.insert_rrsig(rrsig).is_ok()
}

impl FromRow for Zone {
    fn from_row(row: &rusqlite::Row) -> rusqlite::Result<Self> {
        let meta = ZoneMeta::from_row(row)?;

        let name: Name = row.get::<_, SqlName>("name")?.into();
        let zone_type = row.get("zone_type")?;
        let allow_axfr = row.get("allow_axfr")?;
        let dns_class = row.get::<_, u16>("dns_class")?.into();
        let origin = name.to_lowercase();

        Ok(Zone {
            meta,
            name,
            origin,
            zone_type,
            allow_axfr,
            dns_class,
            records: Default::default(),
        })
    }
}

impl Zone {
    /// Load a zone from a DNS zone file
    ///
    /// Reads and parses a DNS zone file, creating a new zone instance
    /// with the records found in the file.
    ///
    /// # Arguments
    ///
    /// * `origin` - The zone origin (root name for the zone)
    /// * `path` - Path to the zone file to read
    /// * `zone_type` - The type of zone to create
    ///
    /// # Returns
    ///
    /// A new zone instance loaded from the file
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or parsed
    pub fn read_from_file(
        origin: Name,
        path: impl AsRef<Path>,
        zone_type: ZoneType,
    ) -> io::Result<Self> {
        let zone_path = path.as_ref();
        info!("loading zone file: {:?}", zone_path);

        let buf = fs::read_to_string(zone_path).inspect_err(|e| {
            error!("failed to read {}: {:?}", zone_path.display(), e);
        })?;

        let (origin, records) = Parser::new(buf, Some(zone_path.to_path_buf()), Some(origin))
            .parse()
            .map_err(|e| {
                error!("failed to parse {}: {:?}", zone_path.display(), e);
                io::Error::other(e)
            })?;

        info!(
            "zone file loaded: {} with {} records",
            origin,
            records.len()
        );
        debug!("zone: {:#?}", records);

        let records = records.into_values();
        let zone = Zone::from_rrsets(origin, records, zone_type);

        Ok(zone)
    }
}

#[cfg(feature = "serde")]
mod serde_records {

    use std::collections::{BTreeMap, btree_map::Entry};

    use serde::{de, ser::SerializeSeq as _};

    use crate::rr::{Record, RecordSet, RecordType, RrKey};

    type RecordsData = BTreeMap<RrKey, RecordSet>;

    pub(super) fn serialize<S>(records: &RecordsData, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let len = records.values().fold(0, |acc, set| acc + set.len());
        let records = records.values().flat_map(|rrset| rrset.signed_records());
        let mut seq = serializer.serialize_seq(Some(len))?;
        for record in records {
            seq.serialize_element(record)?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<RecordsData, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Default)]
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RecordsData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a sequence of DNS records")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut records = RecordsData::default();
                // Attached once every RRset is complete, whatever order they arrive in.
                let mut rrsigs = Vec::new();
                while let Some(record) = seq.next_element::<Record>()? {
                    if record.record_type() == RecordType::RRSIG {
                        rrsigs.push(record);
                        continue;
                    }

                    let key = RrKey::new(record.name().clone(), record.record_type());

                    match records.entry(key) {
                        Entry::Occupied(mut entry) => {
                            entry
                                .get_mut()
                                .push(record.rdata)
                                .map_err(de::Error::custom)?;
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(RecordSet::from_record(record.name().clone(), record));
                        }
                    }
                }
                for rrsig in rrsigs {
                    super::attach_rrsig(&mut records, rrsig);
                }
                Ok(records)
            }
        }

        deserializer.deserialize_seq(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use crate::rr::TimeToLive;

    use super::*;

    fn create_test_name() -> Name {
        Name::from_utf8("test.example.com.").unwrap()
    }

    fn create_test_soa() -> Record<rdata::SOA> {
        let name = create_test_name();
        let soa = rdata::SOA::new(
            name.clone(),
            Name::from_utf8("admin.example.com.").unwrap(),
            1,
            3600,
            1800,
            604800,
            86400,
        );
        Record::from_rdata(name, TimeToLive::from(3600), soa)
    }

    #[test]
    fn test_zone_type_debug() {
        assert!(format!("{:?}", ZoneType::Primary).contains("Primary"));
        assert!(format!("{:?}", ZoneType::Secondary).contains("Secondary"));
        assert!(format!("{:?}", ZoneType::External).contains("External"));
    }

    #[test]
    fn test_zone_creation() {
        let name = create_test_name();
        let soa = create_test_soa();
        let zone = Zone::empty(name.clone(), soa, ZoneType::Primary, false);

        assert_eq!(zone.name(), &name);
        assert_eq!(zone.zone_type(), ZoneType::Primary);
        assert_eq!(zone.dns_class, DNSClass::IN);
        assert!(!zone.allow_axfr());
        assert_eq!(zone.records().count(), 1); // SOA record
        assert!(!zone.is_empty()); // Has SOA record
    }

    #[test]
    fn test_zone_with_allow_axfr() {
        let name = create_test_name();
        let soa = create_test_soa();

        let mut zone = Zone::empty(
            name.clone(),
            soa,
            ZoneType::Primary,
            true, // allow_axfr
        );

        assert_eq!(zone.name(), &name);
        assert_eq!(zone.zone_type(), ZoneType::Primary);
        assert!(zone.allow_axfr());

        // Test set_allow_axfr
        zone.set_allow_axfr(false);
        assert!(!zone.allow_axfr());
    }

    #[test]
    fn test_zone_properties() {
        let name = create_test_name();
        let soa = create_test_soa();
        let zone1 = Zone::empty(name.clone(), soa, ZoneType::Primary, false);

        // Test that zones can be inspected (no Clone trait)
        assert_eq!(zone1.name(), &name);
        assert_eq!(zone1.zone_type(), ZoneType::Primary);
        assert_eq!(zone1.records().count(), 1);
    }

    #[test]
    fn test_zone_id_uniqueness() {
        let name = create_test_name();
        let zone1 = Zone::empty(name.clone(), create_test_soa(), ZoneType::Primary, false);
        let zone2 = Zone::empty(name, create_test_soa(), ZoneType::Primary, false);

        assert_ne!(zone1.id(), zone2.id());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_serialize_zone() {
        let name = create_test_name();
        let soa = create_test_soa();
        let zone = Zone::empty(name, soa, ZoneType::Primary, false);
        let serialized = serde_json::to_value(&zone).unwrap();
        let mut expected: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/test-data/zone.json"
        )))
        .unwrap();

        expected
            .as_object_mut()
            .unwrap()
            .insert("id".to_string(), serde_json::json!(zone.id()));
        // Records only carry a `proof` when DNSSEC is enabled.
        #[cfg(not(feature = "__dnssec"))]
        expected["records"][0]
            .as_object_mut()
            .unwrap()
            .remove("proof");

        eprintln!("{}", serde_json::to_string_pretty(&zone).unwrap());

        assert_eq!(serialized, expected);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_serde_attaches_rrsigs() {
        use crate::rr::{RData, rdata::NULL};

        let name = create_test_name();
        let mut zone = Zone::empty(name.clone(), create_test_soa(), ZoneType::Primary, false);
        // Only the type covered is read, so the rest of the signature can be anything.
        let rrsig = Record::from_rdata(
            name.clone(),
            TimeToLive::from(3600),
            RData::Unknown {
                code: RecordType::RRSIG,
                rdata: NULL::with(vec![0, 6, 1, 2, 3]),
            },
        );
        assert!(zone.attach_rrsig(rrsig.clone()));
        assert!(!zone.attach_rrsig(rrsig), "attached twice");

        let json = serde_json::to_string(&zone).unwrap();
        let zone: Zone = serde_json::from_str(&json).unwrap();

        assert_eq!(zone.records.len(), 1, "no RRSIG RRset");
        let soa = &zone.records[&RrKey::new(name, RecordType::SOA)];
        assert_eq!(soa.rrsigs().len(), 1);
    }
}
