//! Signing zones which are stored in a database: keys, schedules and reloads.
#![cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use walnut_dns::ZoneInfo as _;
use walnut_dns::authority::{NxProofKind, Records as _};
use walnut_dns::catalog::CatalogManager as _;
use walnut_dns::database::{
    DnsSecKeyStore, KeyError, KeyProvider, KeyRole, KeyState, MasterKey, SignError, SqliteStore,
    ZonePersistence, ZoneSettings, ZoneSigner, immediate, zone_status,
};
use walnut_proto::dnssec::rdata::DNSSECRData;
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

/// Add a record which may be cached for `ttl`.
fn add_cached_for(zone: &mut Zone, ttl: Duration) {
    let ttl = u32::try_from(ttl.as_secs()).unwrap();
    let address = RData::A(A::new(192, 0, 2, 1));
    let record = Record::from_rdata(name("long.example.com."), ttl.into(), address);
    zone.upsert(record, SerialNumber::from(1)).unwrap();
}

#[tokio::test]
async fn loads_and_edits_with_ttls_which_outlast_signatures_are_refused() {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), false, Timestamp::now());
    let (signer, id) = (database.signer.clone(), database.id);
    let serial = database.zone().await.serial();

    // Renewed with seven days to go.
    let limit = DAY * 7 - Duration::from_secs(3600);
    let mut long = zone(&[], ZoneType::Primary);
    add_cached_for(&mut long, limit);
    // The DNSKEY records which signing adds take their TTL from here.
    let mut minimum = zone(&[], ZoneType::Primary);
    let soa = walnut_proto::rr::RrKey::new(name("example.com."), RecordType::SOA);
    let soa = minimum.get_mut(&soa).unwrap().records_mut().next().unwrap();
    soa.rdata_mut().as_soa_mut().unwrap().minimum = limit.as_secs() as u32;

    for replacement in [long, minimum] {
        let result = immediate(&mut database.connection, |tx| {
            signer.load(tx, replacement.clone(), Timestamp::now())
        });
        assert!(matches!(result, Err(SignError::Refused(_))), "{result:?}");

        let result = immediate(&mut database.connection, |tx| {
            let mut edited = replacement.clone();
            edited.meta.id = id;
            ZonePersistence::new(tx).upsert(&edited)?;
            signer.sign_edited(tx, id, Timestamp::now())
        });
        assert!(matches!(result, Err(SignError::Refused(_))), "{result:?}");
        assert_eq!(database.zone().await.serial(), serial);
    }

    let mut allowed = zone(&[], ZoneType::Primary);
    add_cached_for(&mut allowed, limit - Duration::from_secs(1));
    immediate(&mut database.connection, |tx| {
        signer.load(tx, allowed, Timestamp::now())
    })
    .unwrap();
}

#[tokio::test]
async fn the_schedule_renews_a_zone_whose_ttls_are_too_long() {
    let mut database = Database::new().await;
    let start = Timestamp::now() - DAY * 8;
    database.enable(ZoneSettings::default(), false, start);

    let mut long = database.zone().await;
    add_cached_for(&mut long, DAY * 30);
    ZonePersistence::new(&database.connection)
        .upsert(&long)
        .unwrap();
    assert_eq!(database.resign(Timestamp::now()), 1);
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
            signer.retire_key(tx, id, tag, false, now)
        })
    };
    assert!(retire(&mut database, old).is_err());

    immediate(&mut database.connection, |tx| {
        signer.generate_key(tx, id, KeyRole::Combined, now)
    })
    .unwrap();
    assert_eq!(dnskeys(&database.zone().await), 2);
    // Too soon: validators may not have the new key yet.
    assert!(retire(&mut database, old).is_err());
    let now = now + DAY;
    let retire = |database: &mut Database, tag| {
        immediate(&mut database.connection, |tx| {
            signer.retire_key(tx, id, tag, false, now)
        })
    };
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

// Rollovers. A validator may hold one version of the zone in its cache while it fetches
// from the next, so what is signed in either must verify with the DNSKEYs of the other.
// Each step below is checked against the one before it.

/// What one version of the zone publishes and signs.
struct Version {
    /// The key tags in the DNSKEY RRset.
    published: BTreeSet<u16>,
    /// The key tags which signed each RRset.
    signed: BTreeMap<(Name, RecordType), BTreeSet<u16>>,
}

impl Version {
    fn of(zone: &Zone) -> Self {
        let published = walnut_dns::authority::Records::records(zone)
            .filter(|rrset| rrset.record_type() == RecordType::DNSKEY)
            .flat_map(|rrset| rrset.records(false))
            .map(|record| match record.rdata() {
                RData::DNSSEC(DNSSECRData::DNSKEY(key)) => key.calculate_key_tag().unwrap(),
                other => panic!("not a DNSKEY: {other}"),
            })
            .collect();
        let signed = walnut_dns::authority::Records::records(zone)
            .map(|rrset| {
                let tags = rrset
                    .rrsigs()
                    .iter()
                    .map(|record| match record.rdata() {
                        RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => rrsig.input().key_tag,
                        other => panic!("not an RRSIG: {other}"),
                    })
                    .collect();
                ((rrset.name().clone(), rrset.record_type()), tags)
            })
            .collect();
        Self { published, signed }
    }

    fn dnskey_signers(&self) -> &BTreeSet<u16> {
        &self.signed[&(name("example.com."), RecordType::DNSKEY)]
    }

    fn data_signers(&self) -> &BTreeSet<u16> {
        &self.signed[&(name("www.example.com."), RecordType::A)]
    }

    /// Signatures cached from `self` verify with the keys of `other`.
    fn verifiable_with(&self, other: &Version) {
        for (rrset, tags) in &self.signed {
            assert!(
                !tags.is_disjoint(&other.published),
                "{rrset:?} signed by {tags:?}, but only {:?} are published",
                other.published
            );
        }
    }
}

/// The versions of a zone as it goes through a rollover, with the parent's DS set.
struct History {
    versions: Vec<Version>,
    parent_ds: BTreeSet<u16>,
}

impl History {
    async fn record(&mut self, database: &Database) {
        let version = Version::of(&database.zone().await);
        // The chain from the parent holds.
        assert!(
            !version.dnskey_signers().is_disjoint(&self.parent_ds),
            "DNSKEY signed by {:?}, but the parent refers to {:?}",
            version.dnskey_signers(),
            self.parent_ds
        );
        version.verifiable_with(&version);
        if let Some(last) = self.versions.last() {
            last.verifiable_with(&version);
            version.verifiable_with(last);
        }
        self.versions.push(version);
    }

    fn latest(&self) -> &Version {
        self.versions.last().unwrap()
    }
}

fn tag_of(database: &Database, role: KeyRole) -> u16 {
    database
        .keys()
        .iter()
        .find(|key| key.role == role)
        .unwrap()
        .key_tag
}

/// An enabled zone, and the history of it with its DS at the parent.
async fn signed_history(split: bool, now: Timestamp) -> (Database, History) {
    let mut database = Database::new().await;
    database.enable(ZoneSettings::default(), split, now);
    let entry = if split {
        KeyRole::KeySigning
    } else {
        KeyRole::Combined
    };
    let mut history = History {
        versions: Vec::new(),
        parent_ds: BTreeSet::from([tag_of(&database, entry)]),
    };
    history.record(&database).await;
    (database, history)
}

fn rollover(database: &mut Database, role: KeyRole, now: Timestamp) -> u16 {
    let (signer, id) = (database.signer.clone(), database.id);
    immediate(&mut database.connection, |tx| {
        signer.start_rollover(tx, id, role, now)
    })
    .unwrap()
    .key_tag
}

/// The longest TTL of the test zone, and the hour allowed for propagation.
const IN_CACHES: Duration = Duration::from_secs(300 + 3600);
const SECOND: Duration = Duration::from_secs(1);

#[tokio::test]
async fn a_zsk_is_replaced_by_pre_publication() {
    let start = Timestamp::now();
    let (mut database, mut history) = signed_history(true, start).await;
    let old = tag_of(&database, KeyRole::ZoneSigning);

    let new = rollover(&mut database, KeyRole::ZoneSigning, start);
    history.record(&database).await;
    assert!(history.latest().published.contains(&new));
    assert_eq!(*history.latest().data_signers(), BTreeSet::from([old]));

    // Not until caches have the new key.
    assert_eq!(database.resign(start + IN_CACHES - SECOND), 0);
    assert_eq!(database.resign(start + IN_CACHES), 1);
    history.record(&database).await;
    assert_eq!(*history.latest().data_signers(), BTreeSet::from([new]));
    assert!(history.latest().published.contains(&old));

    // And the old one stays until what it signed has left them.
    let switched = start + IN_CACHES;
    assert_eq!(database.resign(switched + IN_CACHES - SECOND), 0);
    assert_eq!(database.resign(switched + IN_CACHES), 1);
    history.record(&database).await;
    assert!(!history.latest().published.contains(&old));
    assert_eq!(history.latest().published.len(), 2);
    assert_eq!(database.resign(switched + IN_CACHES), 0);
}

/// Both keys sign until the operator says the parent has the new DS.
async fn double_signature(split: bool, role: KeyRole) {
    let start = Timestamp::now();
    let (mut database, mut history) = signed_history(split, start).await;
    let old = tag_of(&database, role);

    let new = rollover(&mut database, role, start);
    history.record(&database).await;
    assert_eq!(
        *history.latest().dnskey_signers(),
        BTreeSet::from([old, new])
    );

    // Nothing moves on its own, however long it takes.
    assert_eq!(database.resign(start + DAY), 0);

    // The operator swaps the DS at the parent.
    history.parent_ds = BTreeSet::from([new]);
    history.record(&database).await;

    let (signer, id) = (database.signer.clone(), database.id);
    let confirmed = start + DAY;
    let retiring = immediate(&mut database.connection, |tx| {
        signer.ds_published(tx, id, new, DAY, confirmed)
    })
    .unwrap();
    assert_eq!(retiring.len(), 1);
    assert_eq!(retiring[0].key_tag, old);
    history.record(&database).await;
    assert!(history.latest().published.contains(&old));

    // The old DS may be cached for a day.
    assert_eq!(database.resign(confirmed + DAY - SECOND), 0);
    assert_eq!(database.resign(confirmed + DAY), 1);
    history.record(&database).await;
    assert!(!history.latest().published.contains(&old));
    assert_eq!(*history.latest().dnskey_signers(), BTreeSet::from([new]));
}

#[tokio::test]
async fn a_csk_is_replaced_by_double_signature() {
    double_signature(false, KeyRole::Combined).await;
}

#[tokio::test]
async fn a_ksk_is_replaced_by_double_signature() {
    double_signature(true, KeyRole::KeySigning).await;
}

#[tokio::test]
async fn an_early_ds_confirmation_still_waits_for_caches() {
    let start = Timestamp::now();
    let (mut database, _) = signed_history(false, start).await;
    let new = rollover(&mut database, KeyRole::Combined, start);

    let (signer, id) = (database.signer.clone(), database.id);
    let retiring = immediate(&mut database.connection, |tx| {
        signer.ds_published(tx, id, new, Duration::ZERO, start)
    })
    .unwrap();
    assert_eq!(retiring[0].retire_at, Some(start + IN_CACHES));
    assert_eq!(database.resign(start + IN_CACHES - SECOND), 0);
    assert_eq!(database.resign(start + IN_CACHES), 1);
}

#[tokio::test]
async fn retiring_the_new_key_cancels_a_rollover() {
    let start = Timestamp::now();
    let (mut database, mut history) = signed_history(true, start).await;
    let old = tag_of(&database, KeyRole::ZoneSigning);
    let new = rollover(&mut database, KeyRole::ZoneSigning, start);

    let (signer, id) = (database.signer.clone(), database.id);
    immediate(&mut database.connection, |tx| {
        signer.retire_key(tx, id, new, false, start)
    })
    .unwrap();

    database.resign(start + DAY);
    history.record(&database).await;
    assert_eq!(*history.latest().data_signers(), BTreeSet::from([old]));
    assert_eq!(history.latest().published.len(), 2);
    // And it can be tried again.
    rollover(&mut database, KeyRole::ZoneSigning, start + DAY);
}

#[tokio::test]
async fn rollovers_which_cannot_be_safe_are_refused() {
    let start = Timestamp::now();
    let (mut database, _) = signed_history(false, start).await;
    let (signer, id) = (database.signer.clone(), database.id);
    let key = tag_of(&database, KeyRole::Combined);

    immediate(&mut database.connection, |tx| {
        // There is no ZSK to replace, and adding one would take the data from the CSK.
        assert!(
            signer
                .start_rollover(tx, id, KeyRole::ZoneSigning, start)
                .is_err()
        );
        assert!(
            signer
                .generate_key(tx, id, KeyRole::ZoneSigning, start)
                .is_err()
        );
        // Nothing has been replaced yet.
        assert!(signer.ds_published(tx, id, key, DAY, start).is_err());

        signer.start_rollover(tx, id, KeyRole::Combined, start)?;
        // One at a time.
        assert!(
            signer
                .start_rollover(tx, id, KeyRole::Combined, start)
                .is_err()
        );
        // The old key is not a replacement for itself.
        assert!(signer.ds_published(tx, id, key, DAY, start).is_err());
        Ok::<_, SignError>(())
    })
    .unwrap();
}
