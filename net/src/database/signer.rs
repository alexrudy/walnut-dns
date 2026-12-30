//! Signing stored zones.
//!
//! Everything which signs a zone in a database goes through [`ZoneSigner`]: the `walnut`
//! command, the server's re-signing schedule, and anything else which edits records. Its
//! methods take a connection which is already in a transaction, so that an edit and the
//! signatures over it are committed together. Use [`immediate`] to start one.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{Connection, TransactionBehavior};
use walnut_proto::dnssec::rdata::DNSSECRData;
use walnut_proto::dnssec::{DnsSecError, PublicKey as _};
use walnut_proto::rr::{Name, RData, RecordType, RrKey, SerialNumber, Zone, ZoneID, ZoneType};

use super::rollover::transitions;
use super::{
    DnsSecKeyStore, KeyError, KeyProvider, KeyRole, KeyState, StoredKey, ZonePersistence,
    ZoneSettings,
};
use crate::ZoneInfo as _;
use crate::authority::{DnsSecZone, Records};

/// The longest a scheduler may wait between checks. Settings must leave at least this
/// much margin.
pub const MAX_RESIGN_INTERVAL: Duration = Duration::from_secs(3600);

/// Why a zone could not be signed, or its signing changed.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The database failed.
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    /// Signing failed.
    #[error(transparent)]
    DnsSec(#[from] DnsSecError),
    /// A key could not be sealed or unsealed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// What was asked for would not work.
    #[error("{0}")]
    Refused(String),
}

pub(super) fn refused<T>(why: impl Into<String>) -> Result<T, SignError> {
    Err(SignError::Refused(why.into()))
}

/// Run `f` in a transaction which takes the write lock before it reads anything.
///
/// Signing rewrites a whole zone from what it read, so no other writer may come between.
///
/// # Errors
///
/// Returns the error of `f`, after rolling back, or a database error.
pub fn immediate<T, E: From<rusqlite::Error>>(
    connection: &mut Connection,
    f: impl FnOnce(&Connection) -> Result<T, E>,
) -> Result<T, E> {
    // The keys and settings of a zone go with it, which needs foreign keys.
    connection.pragma_update(None, "foreign_keys", true)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let value = f(&transaction)?;
    transaction.commit()?;
    Ok(value)
}

/// What a signing run did.
#[derive(Debug, Clone)]
pub struct SignReport {
    /// The serial of the signed zone.
    pub serial: SerialNumber,
    /// When the first signature runs out.
    pub expires: Timestamp,
}

/// What the schedule found for one zone.
#[derive(Debug)]
pub struct ZoneCheck {
    /// The zone.
    pub zone: Name,
    /// When its first signature runs out, after any signing.
    pub expires: Option<Timestamp>,
    /// Whether it was signed again, or why that failed.
    pub signed: Result<bool, SignError>,
}

/// The signing state of a zone.
#[derive(Debug)]
pub struct ZoneStatusReport {
    /// The zone's settings, if DNSSEC has ever been enabled.
    pub settings: Option<ZoneSettings>,
    /// Its keys, oldest first.
    pub keys: Vec<StoredKey>,
    /// The serial of the stored zone.
    pub serial: SerialNumber,
    /// When the first signature runs out, if there is one.
    pub expires: Option<Timestamp>,
}

/// The signing state of a zone. This needs no master key.
///
/// # Errors
///
/// Returns an error if the database cannot be read.
pub fn zone_status(connection: &Connection, id: ZoneID) -> Result<ZoneStatusReport, SignError> {
    let zone = ZonePersistence::new(connection).get(id)?;
    let store = DnsSecKeyStore::new(connection);
    Ok(ZoneStatusReport {
        settings: store.settings(id)?,
        keys: store.keys(id)?,
        serial: zone.serial(),
        expires: earliest_expiry(&zone, Timestamp::now()),
    })
}

/// When the first signature in a zone runs out.
pub fn earliest_expiry(zone: &Zone, now: Timestamp) -> Option<Timestamp> {
    Records::records(zone)
        .flat_map(|rrset| rrset.rrsigs())
        .filter_map(|record| match record.rdata() {
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => {
                // The field wraps every 136 years: take the time nearest to now.
                let expiration = rrsig.input().sig_expiration.get();
                let offset = expiration.wrapping_sub(now.as_second() as u32) as i32;
                Timestamp::from_second(now.as_second() + i64::from(offset)).ok()
            }
            _ => None,
        })
        .min()
}

/// The longest TTL of any record set in the zone.
pub(super) fn longest_ttl(zone: &Zone) -> Duration {
    let seconds = Records::records(zone)
        .map(|rrset| u32::from(rrset.ttl()))
        .max()
        .unwrap_or_default();
    Duration::from_secs(seconds.into())
}

/// The flags and public key of each DNSKEY the zone publishes.
fn published(zone: &Zone) -> BTreeSet<(u16, Vec<u8>)> {
    let apex = RrKey::new(zone.origin().clone(), RecordType::DNSKEY);
    zone.get(&apex)
        .into_iter()
        .flat_map(|rrset| rrset.records(false))
        .filter_map(|record| match record.rdata() {
            RData::DNSSEC(DNSSECRData::DNSKEY(key)) => {
                Some((key.flags(), key.public_key().public_bytes().to_vec()))
            }
            _ => None,
        })
        .collect()
}

/// Check settings against the zone they are for.
fn check_settings(settings: &ZoneSettings, zone: &Zone) -> Result<(), SignError> {
    if settings.sig_validity.as_secs() > i32::MAX as u64 {
        return refused("the signature validity is too long");
    }
    if settings.resign_before >= settings.sig_validity {
        return refused("resign-before must be shorter than the signature validity");
    }
    // A signature must not run out while a resolver may still cache it.
    let longest = longest_ttl(zone);
    let needed = longest + MAX_RESIGN_INTERVAL;
    if settings.resign_before <= needed {
        return refused(format!(
            "the longest TTL in the zone, {}s, is too long for how it is signed: signatures \
             could run out while still cached. resign-before is {}s, and must be more than \
             {}s: that TTL, and an hour for the schedule",
            longest.as_secs(),
            settings.resign_before.as_secs(),
            needed.as_secs()
        ));
    }
    Ok(())
}

/// Signs the zones of a database, with keys opened by a [`KeyProvider`].
#[derive(Debug, Clone)]
pub struct ZoneSigner {
    provider: Arc<dyn KeyProvider>,
}

impl ZoneSigner {
    /// A signer whose keys are sealed by `provider`.
    pub fn new(provider: Arc<dyn KeyProvider>) -> Self {
        Self { provider }
    }

    /// Sign a zone in memory, as its stored settings say. Returns `None`, leaving the
    /// zone alone, if DNSSEC is not enabled for it.
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be signed. It is then partly changed, and must
    /// not be stored.
    fn sign_in_memory(
        &self,
        connection: &Connection,
        zone: &mut Zone,
        now: Timestamp,
    ) -> Result<Option<SignReport>, SignError> {
        let store = DnsSecKeyStore::new(connection);
        let Some(settings) = store.settings(zone.id())?.filter(|s| s.enabled) else {
            return Ok(None);
        };
        if zone.zone_type() != ZoneType::Primary {
            return refused(format!("{} is not a primary zone", zone.name()));
        }

        // Keys whose time has come change state along with the signatures.
        for key in transitions(&store.keys(zone.id())?, now, longest_ttl(zone)) {
            tracing::info!(
                zone = %zone.name(),
                tag = key.key_tag,
                state = %key.state,
                "signing key changed state"
            );
            store.update(&key)?;
        }

        let keys = store.keys(zone.id())?;
        let mut authority = DnsSecZone::new(zone.clone());
        authority.set_nx_proof_kind(Some(settings.nx_proof.clone()));
        let mut signing = false;
        for key in keys.iter().filter(|key| key.is_published(now)) {
            if key.state == KeyState::Active {
                let signer = key.signer(
                    self.provider.as_ref(),
                    zone.origin().clone(),
                    settings.sig_validity,
                )?;
                authority
                    .add_zone_signing_key(signer)
                    .map_err(|error| SignError::Refused(error.to_string()))?;
                signing = true;
            } else {
                authority.add_published_key(key.dnskey());
            }
        }
        if !signing {
            return refused(format!("{} has no active signing key", zone.name()));
        }

        authority.secure_zone_at(now)?;
        *zone = authority.into_inner();

        match earliest_expiry(zone, now) {
            Some(expires) => Ok(Some(SignReport {
                serial: zone.serial(),
                expires,
            })),
            None => refused(format!("signing {} made no signatures", zone.name())),
        }
    }

    /// [`sign_in_memory`](Self::sign_in_memory), for a zone whose records have changed.
    /// Refuses a zone whose TTLs are too long for its settings.
    fn sign_edited_in_memory(
        &self,
        connection: &Connection,
        zone: &mut Zone,
        now: Timestamp,
    ) -> Result<Option<SignReport>, SignError> {
        let report = self.sign_in_memory(connection, zone, now)?;
        // Checked once signed, since the records which signing adds have TTLs too: those of
        // the DNSKEY records come from the SOA record.
        if report.is_some()
            && let Some(settings) = DnsSecKeyStore::new(connection).settings(zone.id())?
        {
            check_settings(&settings, zone)?;
        }
        Ok(report)
    }

    /// Sign a stored zone whose records have been edited, and store the result. This is the
    /// step which follows any change to a zone's records. Returns `None` if DNSSEC is not
    /// enabled for the zone.
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be signed, or if a TTL is so long that a
    /// signature could run out while it is cached. Roll the transaction back.
    pub fn sign_edited(
        &self,
        connection: &Connection,
        id: ZoneID,
        now: Timestamp,
    ) -> Result<Option<SignReport>, SignError> {
        let zones = ZonePersistence::new(connection);
        let mut zone = zones.get(id)?;
        let report = self.sign_edited_in_memory(connection, &mut zone, now)?;
        if report.is_some() {
            zones.upsert(&zone)?;
        }
        Ok(report)
    }

    /// Sign a stored zone again and store the result. Returns `None` if DNSSEC is not
    /// enabled for the zone.
    ///
    /// Use [`sign_edited`](Self::sign_edited) after changing records. This does not check
    /// their TTLs, since refusing to renew signatures would be worse than any TTL.
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be signed. Roll the transaction back.
    pub fn sign(
        &self,
        connection: &Connection,
        id: ZoneID,
        now: Timestamp,
    ) -> Result<Option<SignReport>, SignError> {
        let zones = ZonePersistence::new(connection);
        let mut zone = zones.get(id)?;
        let report = self.sign_in_memory(connection, &mut zone, now)?;
        if report.is_some() {
            zones.upsert(&zone)?;
        }
        Ok(report)
    }

    /// Store `zone` as the only zone of its name, signing it if the zone it replaces was
    /// signed.
    ///
    /// The serial never goes backwards, since signing may have moved the stored one past
    /// that of the new data.
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be signed or stored, or if it is signed and a TTL
    /// is so long that a signature could run out while it is cached. Roll the transaction
    /// back.
    pub fn load(
        &self,
        connection: &Connection,
        mut zone: Zone,
        now: Timestamp,
    ) -> Result<(ZoneID, Option<SignReport>), SignError> {
        let zones = ZonePersistence::new(connection);
        let name = zone.name().clone();
        let mut report = None;
        if let Some(&id) = zones.ids(&name)?.first() {
            zone.meta.id = id;
            if zones.is_signed_here(id)? {
                let held = zones.get(id)?.serial();
                if zone.serial() <= held {
                    set_serial(&mut zone, held);
                }
                report = self.sign_edited_in_memory(connection, &mut zone, now)?;
            }
        }
        zones.replace(&name, &[&zone])?;
        Ok((zone.id(), report))
    }

    /// Enable DNSSEC for a zone, or change how it is signed, and sign it.
    ///
    /// Keys are made only if the zone has none which are active: a combined signing key,
    /// or with `split`, a key signing key and a zone signing key.
    ///
    /// # Errors
    ///
    /// Returns an error if the settings do not suit the zone, or it cannot be signed.
    pub fn enable(
        &self,
        connection: &Connection,
        id: ZoneID,
        settings: ZoneSettings,
        split: bool,
        now: Timestamp,
    ) -> Result<SignReport, SignError> {
        let zone = ZonePersistence::new(connection).get(id)?;
        if zone.zone_type() != ZoneType::Primary {
            return refused(format!(
                "only primary zones can be signed: load {} with --type primary",
                zone.name()
            ));
        }
        let settings = ZoneSettings {
            enabled: true,
            ..settings
        };
        check_settings(&settings, &zone)?;

        let store = DnsSecKeyStore::new(connection);
        store.set_settings(id, &settings)?;

        let active: Vec<KeyRole> = store
            .keys(id)?
            .iter()
            .filter(|key| key.state == KeyState::Active)
            .map(|key| key.role)
            .collect();
        if active.is_empty() {
            let roles: &[KeyRole] = if split {
                &[KeyRole::KeySigning, KeyRole::ZoneSigning]
            } else {
                &[KeyRole::Combined]
            };
            for &role in roles {
                store.generate(id, role, self.provider.as_ref(), now)?;
            }
        } else if split && !active.contains(&KeyRole::ZoneSigning) {
            return refused("the zone has a combined key: changing to a split is not supported");
        }

        match self.sign_edited(connection, id, now)? {
            Some(report) => Ok(report),
            None => refused("DNSSEC was not enabled"),
        }
    }

    /// Stop signing a zone, and remove its signatures. The keys are kept, so that
    /// enabling it again gives the same DS records.
    ///
    /// Resolvers will reject the zone if its parent still publishes a DS record.
    ///
    /// # Errors
    ///
    /// Returns an error if DNSSEC is not enabled, or the zone cannot be stored.
    pub fn disable(connection: &Connection, id: ZoneID) -> Result<SerialNumber, SignError> {
        let store = DnsSecKeyStore::new(connection);
        let Some(mut settings) = store.settings(id)?.filter(|s| s.enabled) else {
            return refused("DNSSEC is not enabled for this zone");
        };
        settings.enabled = false;
        store.set_settings(id, &settings)?;

        let zones = ZonePersistence::new(connection);
        let mut authority = DnsSecZone::new(zones.get(id)?);
        authority.set_dnssec_enabled(false);
        authority.secure_zone()?;
        let zone = authority.into_inner();
        zones.upsert(&zone)?;
        Ok(zone.serial())
    }

    /// The provider which opens the keys.
    pub(super) fn provider(&self) -> &dyn KeyProvider {
        self.provider.as_ref()
    }

    /// Whether a zone needs signing again: a signature is close to running out, or the
    /// published keys are not the ones which should be.
    fn is_due(connection: &Connection, zone: &Zone, now: Timestamp) -> Result<bool, SignError> {
        let store = DnsSecKeyStore::new(connection);
        let Some(settings) = store.settings(zone.id())?.filter(|s| s.enabled) else {
            return Ok(false);
        };
        let keys = store.keys(zone.id())?;
        if !transitions(&keys, now, longest_ttl(zone)).is_empty() {
            return Ok(true);
        }
        let wanted: BTreeSet<_> = keys
            .iter()
            .filter(|key| key.is_published(now))
            .map(|key| (key.dnskey().flags(), key.public_key.clone()))
            .collect();
        Ok(published(zone) != wanted
            || earliest_expiry(zone, now)
                .is_none_or(|expires| expires <= now + settings.resign_before))
    }

    fn check(
        &self,
        connection: &mut Connection,
        id: ZoneID,
        now: Timestamp,
    ) -> Result<ZoneCheck, SignError> {
        // Look without the write lock first: most checks find nothing to do.
        let (zone, due) = {
            let transaction = connection.transaction()?;
            let zone = ZonePersistence::new(&transaction).get(id)?;
            let due = Self::is_due(&transaction, &zone, now)?;
            (zone, due)
        };
        let mut check = ZoneCheck {
            zone: zone.name().clone(),
            expires: earliest_expiry(&zone, now),
            signed: Ok(false),
        };
        if due {
            let signed = immediate(connection, |transaction| {
                // Someone else may have signed it while we waited for the lock.
                let zone = ZonePersistence::new(transaction).get(id)?;
                if !Self::is_due(transaction, &zone, now)? {
                    return Ok(None);
                }
                self.sign(transaction, id, now)
            });
            check.signed = signed.map(|report| {
                if let Some(report) = &report {
                    check.expires = Some(report.expires);
                }
                report.is_some()
            });
        }
        Ok(check)
    }

    /// Sign again every enabled zone which needs it. A zone which fails does not stop the
    /// others.
    ///
    /// # Errors
    ///
    /// Returns an error if the zones cannot be listed. A zone which cannot even be read
    /// has an error of its own in the list.
    pub fn resign_due(
        &self,
        connection: &mut Connection,
        now: Timestamp,
    ) -> Result<Vec<Result<ZoneCheck, SignError>>, SignError> {
        let ids = DnsSecKeyStore::new(connection).enabled_zones()?;
        Ok(ids
            .into_iter()
            .map(|id| self.check(connection, id, now))
            .collect())
    }
}

/// Set the serial in a zone's SOA record.
fn set_serial(zone: &mut Zone, serial: SerialNumber) {
    let apex = RrKey::new(zone.origin().clone(), RecordType::SOA);
    if let Some(soa) = zone
        .get_mut(&apex)
        .and_then(|rrset| rrset.records_mut().next())
        .and_then(|record| record.rdata_mut().as_soa_mut())
    {
        soa.serial = serial.get();
    }
}
