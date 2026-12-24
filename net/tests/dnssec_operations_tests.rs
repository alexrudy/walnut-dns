//! Signing zones which are stored in a database: keys, schedules and reloads.
#![cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use walnut_dns::ZoneInfo as _;
use walnut_dns::authority::{NxProofKind, Records as _};
use walnut_dns::catalog::CatalogManager as _;
use walnut_dns::database::{
    DnsSecKeyStore, KeyError, KeyProvider, KeyRole, KeyState, MasterKey, SignError, SqliteStore,
    ZoneSettings, ZoneSigner, immediate, zone_status,
};
use walnut_proto::rr::rdata::{A, SOA};
use walnut_proto::rr::{Name, RData, Record, RecordType, SerialNumber, Zone, ZoneID, ZoneType};

const DAY: Duration = Duration::from_secs(86400);

fn name(name: &str) -> Name {
    name.parse().unwrap()
}

fn zone(records: &[&str], zone_type: ZoneType) -> Zone {
    let soa = SOA::new(
        name("ns.example.com."),
        name("admin.example.com."),
        1,
        3600,
        600,
        86400,
        300,
    );
    let origin = name("example.com.");
    let mut zone = Zone::empty(
        origin.clone(),
        Record::from_rdata(origin, 300.into(), soa),
        zone_type,
        true,
    );
    for owner in records {
        let record = Record::from_rdata(name(owner), 300.into(), RData::A(A::new(192, 0, 2, 1)));
        zone.upsert(record, SerialNumber::from(1)).unwrap();
    }
    zone
}

fn master_key(byte: u8) -> Arc<MasterKey> {
    Arc::new(MasterKey::from_bytes(&[byte; 32]).unwrap())
}

/// A database file holding one unsigned primary zone.
struct Database {
    _directory: tempfile::TempDir,
    store: SqliteStore,
    connection: rusqlite::Connection,
    signer: ZoneSigner,
    id: ZoneID,
}

impl Database {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("zones.db");
        let store = SqliteStore::new(rusqlite::Connection::open(&path).unwrap().into())
            .await
            .unwrap();
        let id = store
            .load(zone(&["www.example.com."], ZoneType::Primary))
            .await
            .unwrap();
        Self {
            _directory: directory,
            store,
            connection: rusqlite::Connection::open(&path).unwrap(),
            signer: ZoneSigner::new(master_key(1)),
            id,
        }
    }

    fn enable(&mut self, settings: ZoneSettings, split: bool, now: Timestamp) {
        let (signer, id) = (self.signer.clone(), self.id);
        immediate(&mut self.connection, |tx| {
            signer.enable(tx, id, settings, split, now)
        })
        .unwrap();
    }

    async fn zone(&self) -> Zone {
        self.store.get(self.id).await.unwrap().unwrap()
    }

    fn keys(&self) -> Vec<walnut_dns::database::StoredKey> {
        DnsSecKeyStore::new(&self.connection).keys(self.id).unwrap()
    }

    /// The zones which the schedule signed at `now`.
    fn resign(&mut self, now: Timestamp) -> usize {
        self.signer
            .resign_due(&mut self.connection, now)
            .unwrap()
            .into_iter()
            .filter(|check| *check.as_ref().unwrap().signed.as_ref().unwrap())
            .count()
    }
}

/// How many RRsets of a type the zone has, and whether all but NS are signed.
fn count(zone: &Zone, record_type: RecordType) -> usize {
    zone.keys()
        .filter(|key| key.record_type == record_type)
        .count()
}

fn signatures(zone: &Zone) -> usize {
    walnut_dns::authority::Records::records(zone)
        .map(|rrset| rrset.rrsigs().len())
        .sum()
}

fn dnskeys(zone: &Zone) -> usize {
    zone.get(&walnut_proto::rr::RrKey::new(
        name("example.com."),
        RecordType::DNSKEY,
    ))
    .map_or(0, |rrset| rrset.records(false).count())
}

#[tokio::test]
async fn enabling_signs_the_stored_zone_and_keeps_the_key_sealed() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), false, Timestamp::now());

    let zone = database.zone().await;
    assert_eq!(dnskeys(&zone), 1);
    assert!(count(&zone, RecordType::NSEC) > 0);
    assert!(signatures(&zone) > 0);
    assert_eq!(zone.serial().get(), 2);

    let keys = database.keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].role, KeyRole::Combined);
    let signer = |byte| keys[0].signer(master_key(byte).as_ref(), name("example.com."), DAY);
    assert!(signer(1).is_ok());
    assert!(matches!(
        signer(2),
        Err(SignError::Key(KeyError::WrongMasterKey { .. }))
    ));
}

#[test]
fn a_sealed_key_only_opens_where_it_was_sealed() {
    let key = master_key(7);
    let sealed = key.seal(b"row/zone", b"private").unwrap();
    assert!(!sealed.ciphertext.windows(7).any(|w| w == b"private"));
    assert_eq!(*key.unseal(b"row/zone", &sealed).unwrap(), b"private");
    assert!(matches!(
        key.unseal(b"row/other", &sealed),
        Err(KeyError::Seal)
    ));
}

#[test]
fn master_key_files_must_be_private() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("master.key");
    MasterKey::generate_file(&path).unwrap();
    MasterKey::from_file(&path).unwrap();
    // Never written over.
    assert!(MasterKey::generate_file(&path).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            MasterKey::from_file(&path),
            Err(KeyError::Exposed(_))
        ));
    }
}

#[tokio::test]
async fn a_reload_is_signed_with_the_same_keys_and_a_later_serial() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), false, Timestamp::now());
    let before = database.keys();
    let serial = database.zone().await.serial();

    // Without the signer, a signed zone cannot be overwritten.
    let replacement = zone(&["www.example.com.", "new.example.com."], ZoneType::Primary);
    assert!(database.store.load(replacement.clone()).await.is_err());

    let signer = database.signer.clone();
    let (id, report) = immediate(&mut database.connection, |tx| {
        signer.load(tx, replacement, Timestamp::now())
    })
    .unwrap();
    assert_eq!(id, database.id);
    assert!(report.is_some());

    let loaded = database.zone().await;
    assert!(loaded.serial() > serial);
    assert!(
        walnut_dns::authority::Records::records(&loaded)
            .filter(|rrset| *rrset.name() == name("new.example.com."))
            .all(|rrset| !rrset.rrsigs().is_empty())
    );
    assert_eq!(database.keys()[0].id, before[0].id);
}

#[tokio::test]
async fn a_failed_signing_changes_nothing() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), false, Timestamp::now());
    let serial = database.zone().await.serial();

    let wrong = ZoneSigner::new(master_key(2));
    let replacement = zone(&["other.example.com."], ZoneType::Primary);
    let result = immediate(&mut database.connection, |tx| {
        wrong.load(tx, replacement, Timestamp::now())
    });
    assert!(matches!(result, Err(SignError::Key(_))));

    let zone = database.zone().await;
    assert_eq!(zone.serial(), serial);
    assert_eq!(count(&zone, RecordType::A), 1);
}

#[tokio::test]
async fn the_schedule_signs_again_before_signatures_expire() {
    let mut database = Database::new().await;
    let start = Timestamp::now() - DAY * 30;
    database.enable(ZoneSettings::default(), false, start);

    // Signed for fourteen days, and due again with seven to go.
    assert_eq!(database.resign(start + DAY * 6), 0);
    assert_eq!(database.resign(start + DAY * 8), 1);
    assert_eq!(database.resign(start + DAY * 8), 0);

    // Long after all of those expired.
    assert_eq!(database.resign(Timestamp::now()), 1);
    let status = zone_status(&database.connection, database.id).unwrap();
    assert!(status.expires.unwrap() > Timestamp::now() + DAY * 13);
}

#[tokio::test]
async fn disabling_removes_signatures_and_keeps_keys() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), false, Timestamp::now());
    let key = database.keys()[0].id.clone();

    let id = database.id;
    immediate(&mut database.connection, |tx| ZoneSigner::disable(tx, id)).unwrap();
    let zone = database.zone().await;
    assert_eq!(signatures(&zone), 0);
    assert_eq!(dnskeys(&zone), 0);
    assert_eq!(count(&zone, RecordType::NSEC), 0);
    assert_eq!(database.resign(Timestamp::now() + DAY * 30), 0);

    database.enable(ZoneSettings::default(), false, Timestamp::now());
    assert_eq!(database.keys().len(), 1);
    assert_eq!(database.keys()[0].id, key);
}

#[tokio::test]
async fn settings_can_move_to_nsec3() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), true, Timestamp::now());
    assert_eq!(dnskeys(&database.zone().await), 2);

    let settings = ZoneSettings {
        nx_proof: NxProofKind::nsec3(),
        ..Default::default()
    };
    database.enable(settings, false, Timestamp::now());
    let zone = database.zone().await;
    assert_eq!(count(&zone, RecordType::NSEC), 0);
    assert!(count(&zone, RecordType::NSEC3) > 0);
    assert_eq!(database.keys().len(), 2);
}

#[tokio::test]
async fn settings_which_would_let_signatures_lapse_are_refused() {
    let mut database = Database::new().await;
    let (signer, id) = (database.signer.clone(), database.id);
    for (sig_validity, resign_before) in [
        (DAY, DAY),
        // Less than the longest TTL and an hour.
        (DAY, Duration::from_secs(600)),
    ] {
        let settings = ZoneSettings {
            sig_validity,
            resign_before,
            ..Default::default()
        };
        let result = immediate(&mut database.connection, |tx| {
            signer.enable(tx, id, settings, false, Timestamp::now())
        });
        assert!(matches!(result, Err(SignError::Refused(_))), "{result:?}");
    }
    assert!(database.keys().is_empty());
}

#[tokio::test]
async fn only_primary_zones_are_signed() {
    let mut database = Database::new().await;
    database
        .store
        .load(zone(&[], ZoneType::External))
        .await
        .unwrap();
    let (signer, id) = (database.signer.clone(), database.id);
    let result = immediate(&mut database.connection, |tx| {
        signer.enable(tx, id, ZoneSettings::default(), false, Timestamp::now())
    });
    assert!(matches!(result, Err(SignError::Refused(_))), "{result:?}");
}

#[tokio::test]
async fn a_key_is_retired_only_once_there_is_another() {
    let mut database = Database::new().await;
    let now = Timestamp::now();
    database.enable(ZoneSettings::default(), false, now);
    let (signer, id) = (database.signer.clone(), database.id);
    let old = database.keys()[0].key_tag;

    let retire = |database: &mut Database, tag| {
        immediate(&mut database.connection, |tx| {
            signer.retire_key(tx, id, tag, now)
        })
    };
    assert!(retire(&mut database, old).is_err());

    immediate(&mut database.connection, |tx| {
        signer.generate_key(tx, id, KeyRole::Combined, now)
    })
    .unwrap();
    assert_eq!(dnskeys(&database.zone().await), 2);
    retire(&mut database, old).unwrap();
    assert_eq!(database.keys()[0].state, KeyState::Retired);

    // Still published while its signatures may be cached, but no longer signing.
    let zone = database.zone().await;
    assert_eq!(dnskeys(&zone), 2);
    assert!(
        walnut_dns::authority::Records::records(&zone)
            .flat_map(|rrset| rrset.rrsigs())
            .all(|record| !record.rdata().to_string().contains(&format!(" {old} ")))
    );

    // And then the schedule takes it out.
    assert_eq!(database.resign(now + DAY), 1);
    assert_eq!(dnskeys(&database.zone().await), 1);
}
