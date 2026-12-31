//! Replacing signing keys without a validator ever holding data it cannot check.
//!
//! The rule throughout: whatever a resolver has cached must verify against whatever else
//! it has cached, or fetches next. So a key is in the DNSKEY RRset before it is the only
//! one signing, and stays there until what it signed has expired from caches.
//!
//! - A **zone signing key** is replaced by pre-publication
//!   ([RFC 6781 section 4.1.1.1](https://datatracker.ietf.org/doc/html/rfc6781#section-4.1.1.1)):
//!   the new key is published, takes over once caches have it, and the old one leaves once
//!   its signatures are gone from them. This needs nobody.
//! - A **key which a DS refers to** (a KSK or CSK) is replaced by double signature
//!   ([section 4.1.2](https://datatracker.ietf.org/doc/html/rfc6781#section-4.1.2)): both
//!   keys sign until the operator says the parent publishes the new DS.
//!
//! The times are held by each key. `activate_at` is when validators can be relied on to
//! have it, `retire_at` when it stops signing, and `delete_at` when it is unpublished.

use std::time::Duration;

use jiff::Timestamp;
use rusqlite::Connection;
use walnut_proto::rr::ZoneID;

use super::signer::{longest_ttl, refused};
use super::{
    DnsSecKeyStore, KeyRole, KeyState, MAX_RESIGN_INTERVAL, SignError, StoredKey, ZonePersistence,
    ZoneSigner,
};

/// Allowed for a change to reach every server of the zone, and for the schedule to run.
const PROPAGATION: Duration = MAX_RESIGN_INTERVAL;

/// Whether a DS can refer to the key.
pub(super) fn is_entry_point(key: &StoredKey) -> bool {
    key.role != KeyRole::ZoneSigning
}

/// When a key published at `now` will have reached every validator which needs it.
fn in_caches_by(now: Timestamp, longest_ttl: Duration) -> Timestamp {
    now + longest_ttl + PROPAGATION
}

/// Whether `key` is signing, and not about to stop.
fn keeps_signing(key: &StoredKey, now: Timestamp) -> bool {
    key.state == KeyState::Active && key.retire_at.is_none_or(|at| at > now)
}

/// The keys whose state is due to change at `now`, as they should become.
pub(super) fn transitions(
    keys: &[StoredKey],
    now: Timestamp,
    longest_ttl: Duration,
) -> Vec<StoredKey> {
    let mut keys = keys.to_vec();
    let mut changed = Vec::new();

    for key in &mut keys {
        if key.state == KeyState::Published && key.activate_at.is_some_and(|at| at <= now) {
            key.state = KeyState::Active;
            changed.push(key.clone());
        }
    }

    for index in 0..keys.len() {
        let key = &keys[index];
        if key.state != KeyState::Active || key.retire_at.is_none_or(|at| at > now) {
            continue;
        }
        // Never retire a key with nothing to take its place.
        let replaced = keys.iter().any(|other| {
            other.id != key.id
                && is_entry_point(other) == is_entry_point(key)
                && keeps_signing(other, now)
        });
        if replaced {
            let key = &mut keys[index];
            key.state = KeyState::Retired;
            key.delete_at
                .get_or_insert_with(|| in_caches_by(now, longest_ttl));
            changed.push(key.clone());
        }
    }

    changed
}

/// Whether the keys which would sign in place of `key` have reached validators.
fn can_be_replaced(key: &StoredKey, keys: &[StoredKey], now: Timestamp) -> bool {
    let mut others = keys
        .iter()
        .filter(|other| {
            other.id != key.id
                && is_entry_point(other) == is_entry_point(key)
                && keeps_signing(other, now)
        })
        .peekable();
    others.peek().is_none() || others.any(|other| other.activate_at.is_none_or(|at| at <= now))
}

impl ZoneSigner {
    /// Add an active key to a zone, and sign it again if it is enabled. It signs beside
    /// the keys already there.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be made or the zone signed, or if adding it
    /// would take signing away from another key before validators know the new one.
    pub fn generate_key(
        &self,
        connection: &Connection,
        id: ZoneID,
        role: KeyRole,
        now: Timestamp,
    ) -> Result<StoredKey, SignError> {
        let store = DnsSecKeyStore::new(connection);
        // The first zone signing key takes the data away from the other keys at once.
        if role == KeyRole::ZoneSigning
            && !store
                .keys(id)?
                .iter()
                .any(|key| key.role == role && key.state == KeyState::Active)
        {
            return refused(
                "the zone has no active ZSK to add to: changing between a combined key \
                 and a split is not supported",
            );
        }

        let zone = ZonePersistence::new(connection).get(id)?;
        let mut key = store.generate(id, role, self.provider(), now)?;
        key.activate_at = Some(in_caches_by(now, longest_ttl(&zone)));
        store.update(&key)?;
        self.sign(connection, id, now)?;
        Ok(key)
    }

    /// Begin replacing the key of this role, and return the new one.
    ///
    /// A zone signing key is replaced from here on by the schedule. A KSK or CSK signs
    /// beside the old one until [`ds_published`](Self::ds_published).
    ///
    /// # Errors
    ///
    /// Returns an error if the zone is not signed, has no key of this role, or is already
    /// replacing one.
    pub fn start_rollover(
        &self,
        connection: &Connection,
        id: ZoneID,
        role: KeyRole,
        now: Timestamp,
    ) -> Result<StoredKey, SignError> {
        let store = DnsSecKeyStore::new(connection);
        if !store.settings(id)?.is_some_and(|settings| settings.enabled) {
            return refused("DNSSEC is not enabled for this zone");
        }

        let keys = store.keys(id)?;
        let mut current: Vec<StoredKey> = keys
            .into_iter()
            .filter(|key| key.role == role && key.state != KeyState::Retired)
            .collect();
        match current.as_slice() {
            [] => return refused("the zone has no key of that role to replace"),
            [key] if key.state == KeyState::Active && key.retire_at.is_none() => {}
            _ => return refused("a rollover of that role is already under way"),
        }

        let zone = ZonePersistence::new(connection).get(id)?;
        let ready = in_caches_by(now, longest_ttl(&zone));
        let mut new = store.generate(id, role, self.provider(), now)?;
        new.activate_at = Some(ready);
        if role == KeyRole::ZoneSigning {
            new.state = KeyState::Published;
            for old in &mut current {
                old.retire_at = Some(ready);
                store.update(old)?;
            }
        }
        store.update(&new)?;
        self.sign(connection, id, now)?;
        Ok(new)
    }

    /// The parent now publishes the DS of the KSK or CSK with this tag: retire the ones
    /// it replaces, once nothing cached can still need them. `ds_ttl` is how long the
    /// parent's old DS may be cached. Returns the keys to be retired, with their times.
    ///
    /// Saying this before the parent publishes the new DS will break the zone.
    ///
    /// # Errors
    ///
    /// Returns an error if the key is not a new KSK or CSK with older ones to replace, or
    /// the zone cannot be signed.
    pub fn ds_published(
        &self,
        connection: &Connection,
        id: ZoneID,
        key_tag: u16,
        ds_ttl: Duration,
        now: Timestamp,
    ) -> Result<Vec<StoredKey>, SignError> {
        let store = DnsSecKeyStore::new(connection);
        let keys = store.keys(id)?;
        let replaceable = |key: &StoredKey| {
            is_entry_point(key) && key.state == KeyState::Active && key.retire_at.is_none()
        };
        let Some(position) = keys
            .iter()
            .position(|key| key.key_tag == key_tag && replaceable(key))
        else {
            return refused(format!(
                "the zone has no active KSK or CSK with tag {key_tag}"
            ));
        };

        // Keys are listed oldest first.
        let mut old: Vec<StoredKey> = keys[..position]
            .iter()
            .filter(|key| replaceable(key))
            .cloned()
            .collect();
        if old.is_empty() {
            return refused(format!("key {key_tag} has no older key to replace"));
        }

        // Past the old DS leaving caches, and what only the old key signed.
        let remove_at = (now + ds_ttl).max(keys[position].activate_at.unwrap_or(now));
        for key in &mut old {
            key.retire_at = Some(remove_at);
            key.delete_at = Some(remove_at);
            store.update(key)?;
        }
        self.sign(connection, id, now)?;
        Ok(old)
    }

    /// Stop signing with the key which has this tag, and sign the zone again. The key
    /// stays in the DNSKEY RRset while its signatures may be cached. Retiring the new key
    /// of a rollover cancels it.
    ///
    /// With `force`, do not wait for its replacement to reach validators: for a key which
    /// is compromised.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no such key, if it is the last one which can sign, if
    /// it is too soon and not forced, or if the zone cannot be signed.
    pub fn retire_key(
        &self,
        connection: &Connection,
        id: ZoneID,
        key_tag: u16,
        force: bool,
        now: Timestamp,
    ) -> Result<StoredKey, SignError> {
        let store = DnsSecKeyStore::new(connection);
        let mut keys = store.keys(id)?;
        let mut matching = keys
            .iter()
            .enumerate()
            .filter(|(_, key)| key.key_tag == key_tag && key.state != KeyState::Retired);
        let Some((position, _)) = matching.next() else {
            return refused(format!("the zone has no key in use with tag {key_tag}"));
        };
        if matching.next().is_some() {
            return refused(format!("more than one key has tag {key_tag}"));
        }
        let key = keys[position].clone();

        if store.settings(id)?.is_some_and(|s| s.enabled) {
            let others = || {
                keys.iter()
                    .filter(|other| other.state == KeyState::Active && other.id != key.id)
            };
            if others().next().is_none() {
                return refused("this is the only active key: generate its replacement first");
            }
            if is_entry_point(&key) && !others().any(is_entry_point) {
                return refused(
                    "this is the only key a DS can refer to: generate its replacement first",
                );
            }
            if !force && key.state == KeyState::Active && !can_be_replaced(&key, &keys, now) {
                return refused(
                    "its replacement may not have reached validators yet: try later, or \
                     force it",
                );
            }
        }

        let zone = ZonePersistence::new(connection).get(id)?;
        let retired = &mut keys[position];
        retired.state = KeyState::Retired;
        retired.retire_at = Some(now);
        retired.delete_at = Some(in_caches_by(now, longest_ttl(&zone)));
        let retired = retired.clone();
        store.update(&retired)?;

        // Anything waiting on this key to replace it is no longer to be retired.
        for (index, old) in keys.iter().enumerate() {
            let waiting = old.state == KeyState::Active && old.retire_at.is_some();
            let has_successor = keys[index + 1..].iter().any(|later| {
                is_entry_point(later) == is_entry_point(old) && later.state != KeyState::Retired
            });
            if waiting && !has_successor {
                let mut old = old.clone();
                old.retire_at = None;
                old.delete_at = None;
                store.update(&old)?;
            }
        }

        self.sign(connection, id, now)?;
        Ok(retired)
    }
}
