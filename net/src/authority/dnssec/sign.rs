//! Signing a zone: the DNSKEY RRset, the NSEC or NSEC3 chain, and the signatures.
//!
//! A signing run starts from the zone's own data. Everything which an earlier run added is
//! removed first, so that nothing stale survives a change of keys, records or proof kind.
//!
//! Only authoritative data is signed ([RFC 4035 section 2.2]). At a delegation, the NS
//! RRset belongs to the child, so only DS (and NSEC) are signed. Names below a delegation
//! are glue: they are neither signed nor part of the chain.
//!
//! [RFC 4035 section 2.2]: https://datatracker.ietf.org/doc/html/rfc4035#section-2.2

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::Timestamp;
use tracing::debug;
use walnut_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG};
use walnut_proto::dnssec::{DnsSecError, DnsSecResult, DnssecSigner, Nsec3HashAlgorithm};
use walnut_proto::rr::{Name, RData, Record, RecordSet, RecordType, RrKey, TimeToLive};

use super::{DnsSecZone, NxProofKind};
use crate::authority::{Lookup, Records, ZoneInfo};

/// Signatures start this long before they are made, to tolerate validators whose clocks
/// are behind ours.
const INCEPTION_OFFSET: Duration = Duration::from_secs(3600);

/// Where a name sits relative to the delegations in the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    /// The zone is authoritative for the name.
    Authoritative,
    /// The name is delegated to a child zone.
    Cut,
    /// The name is glue below a delegation, or outside the zone.
    Occluded,
}

impl Position {
    /// Whether an RRset of this type, at a name in this position, is signed.
    fn signs(self, record_type: RecordType) -> bool {
        match self {
            Position::Authoritative => true,
            Position::Cut => matches!(record_type, RecordType::DS | RecordType::NSEC),
            Position::Occluded => false,
        }
    }
}

/// The names at which the zone delegates to a child.
struct Cuts {
    origin: Name,
    cuts: BTreeSet<Name>,
}

impl Cuts {
    fn find<Z: Records + ZoneInfo>(zone: &Z) -> Self {
        let origin = zone.origin().clone();
        let cuts = zone
            .records()
            .filter(|rrset| rrset.record_type() == RecordType::NS && !rrset.is_empty())
            .map(RecordSet::name)
            .filter(|&name| *name != origin)
            .cloned()
            .collect();
        Self { origin, cuts }
    }

    fn position(&self, name: &Name) -> Position {
        if !self.origin.zone_of(name) {
            return Position::Occluded;
        }

        let mut ancestor = name.base_name();
        while ancestor != self.origin && self.origin.zone_of(&ancestor) {
            if self.cuts.contains(&ancestor) {
                return Position::Occluded;
            }
            ancestor = ancestor.base_name();
        }

        if self.cuts.contains(name) {
            Position::Cut
        } else {
            Position::Authoritative
        }
    }
}

/// The record types present at each name which belongs in the NSEC or NSEC3 chain.
fn chain_names<Z: Records>(zone: &Z, cuts: &Cuts) -> BTreeMap<Name, BTreeSet<RecordType>> {
    let mut names = BTreeMap::<Name, BTreeSet<RecordType>>::new();
    for rrset in zone.records().filter(|rrset| !rrset.is_empty()) {
        let record_type = rrset.record_type();
        let listed = match cuts.position(rrset.name()) {
            Position::Authoritative => true,
            // Addresses at the cut itself are glue, and are not listed.
            Position::Cut => matches!(record_type, RecordType::NS | RecordType::DS),
            Position::Occluded => false,
        };
        if listed {
            names
                .entry(rrset.name().clone())
                .or_default()
                .insert(record_type);
        }
    }
    names
}

/// The keys which sign an RRset of this type.
///
/// Keys with the secure entry point flag sign the DNSKEY RRset, and the others sign
/// everything else. An algorithm with only one of the two kinds uses it for everything,
/// which is how a combined signing key works. Each algorithm in the DNSKEY RRset signs
/// every RRset ([RFC 4035 section 2.2](https://datatracker.ietf.org/doc/html/rfc4035#section-2.2)).
fn signers_for(
    keys: &[DnssecSigner],
    record_type: RecordType,
) -> impl Iterator<Item = &DnssecSigner> {
    let wants_entry_point = record_type == RecordType::DNSKEY;
    let usable = move |key: &&DnssecSigner| key.is_zone_signing_key();

    keys.iter().filter(usable).filter(move |key| {
        let algorithm = key.key().algorithm();
        key.dnskey().secure_entry_point() == wants_entry_point
            || !keys.iter().filter(usable).any(|other| {
                other.key().algorithm() == algorithm
                    && other.dnskey().secure_entry_point() == wants_entry_point
            })
    })
}

/// Replace the signatures of an RRset with new ones.
fn sign_rrset<Z: ZoneInfo>(
    zone: &Z,
    rrset: &mut RecordSet,
    keys: &[DnssecSigner],
    now: Timestamp,
) -> DnsSecResult<()> {
    for signer in signers_for(keys, rrset.record_type()) {
        debug!(
            "signing rr_set: {}, {} with: {}",
            rrset.name(),
            rrset.record_type(),
            signer.key().algorithm(),
        );

        let rrsig = RRSIG::from_rrset_with_expiration(
            rrset,
            zone.dns_class(),
            now - INCEPTION_OFFSET,
            now + signer.sig_duration(),
            signer,
        )?;

        rrset
            .insert_rrsig(Record::from_rdata(
                rrset.name().clone(),
                rrset.ttl(),
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
            ))
            .map_err(|_| DnsSecError::Message("Mismatched DNSSEC records in record set"))?;
    }

    Ok(())
}

impl<Z> DnsSecZone<Z>
where
    Z: Records + ZoneInfo + Lookup,
{
    /// Secure the zone with DNSSEC
    ///
    /// Replaces all of the zone's DNSSEC data:
    /// 1. Removes old signatures and NSEC, NSEC3 and NSEC3PARAM records
    /// 2. Publishes the configured keys as the DNSKEY RRset
    /// 3. Increments the SOA serial number
    /// 4. Generates NSEC or NSEC3 records for non-existence proofs
    /// 5. Signs the authoritative records
    ///
    /// If DNSSEC is disabled for this zone, the DNSSEC data is removed instead.
    ///
    /// This should be called after any zone modifications to maintain
    /// DNSSEC validity.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails, or if the zone is signed but there are no keys
    /// to sign it with. After an error, the zone may be partly signed.
    pub fn secure_zone(&mut self) -> DnsSecResult<()> {
        self.secure_zone_at(Timestamp::now())
    }

    /// [`secure_zone`](Self::secure_zone), with signatures made as of `now`: they start
    /// an hour before it, and run out a signature validity period after it.
    ///
    /// # Errors
    ///
    /// The same as [`secure_zone`](Self::secure_zone).
    #[tracing::instrument(skip_all, level = "trace")]
    pub fn secure_zone_at(&mut self, now: Timestamp) -> DnsSecResult<()> {
        if !self.is_dnssec_enabled {
            self.unsign();
            self.zone.increment_soa_serial();
            return Ok(());
        }

        if self.secure_keys.is_empty() {
            if self.has_dnskey() {
                return Err(DnsSecError::Message(
                    "zone is signed, but there are no keys to sign it with",
                ));
            }
            self.zone.increment_soa_serial();
            return Ok(());
        }

        debug!("signing zone: {}", self.zone.origin());
        self.unsign();
        self.publish_keys()?;
        // The new serial is what gets signed.
        self.zone.increment_soa_serial();

        match self.nx_proof_kind.clone() {
            Some(NxProofKind::Nsec) => self.nsec_zone()?,
            Some(NxProofKind::Nsec3 {
                algorithm,
                salt,
                iterations,
                opt_out,
            }) => self.nsec3_zone(algorithm, &salt, iterations, opt_out)?,
            None => (),
        }

        self.sign_zone(now)
    }

    fn has_dnskey(&self) -> bool {
        let key = RrKey::new(self.zone.origin().clone(), RecordType::DNSKEY);
        self.zone.get(&key).is_some()
    }

    /// Remove everything which signing adds to a zone.
    fn unsign(&mut self) {
        let origin = self.zone.origin().clone();
        let generated: Vec<RrKey> = self
            .zone
            .keys()
            .filter(|key| {
                matches!(
                    key.record_type,
                    RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
                ) || (key.record_type == RecordType::DNSKEY && key.name == origin)
            })
            .cloned()
            .collect();

        for key in generated {
            self.zone.remove(&key);
        }

        for rrset in self.zone.records_mut() {
            rrset.clear_rrsigs();
        }
    }

    fn publish_keys(&mut self) -> DnsSecResult<()> {
        let ttl = self.zone.minimum_ttl();
        let records: Vec<Record> = self
            .secure_keys
            .iter()
            .map(|signer| signer.dnskey())
            .chain(&self.published_keys)
            .map(|dnskey| {
                let dnskey: DNSKEY = dnskey.clone();
                Record::from_rdata(
                    self.zone.origin().clone(),
                    ttl,
                    RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
                )
            })
            .collect();
        self.add_records(records)
    }

    fn add_records(&mut self, records: Vec<Record>) -> DnsSecResult<()> {
        let serial = self.zone.serial();
        for record in records {
            self.zone
                .upsert(record, serial)
                .map_err(|_| DnsSecError::Message("generated record does not fit the zone"))?;
        }
        Ok(())
    }

    /// The TTL of NSEC and NSEC3 records: the lower of the SOA's TTL and MINIMUM
    /// ([RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077)).
    fn negative_ttl(&self) -> TimeToLive {
        let minimum = self.zone.minimum_ttl();
        self.zone
            .soa()
            .map_or(minimum, |soa| minimum.min(soa.ttl()))
    }

    fn nsec_zone(&mut self) -> DnsSecResult<()> {
        let names = chain_names(&self.zone, &Cuts::find(&self.zone));
        let ttl = self.negative_ttl();

        // Each name points at the one after it, and the last back to the first.
        let next_names = names.keys().cycle().skip(1);
        let records = names
            .iter()
            .zip(next_names)
            .map(|((name, types), next)| {
                let rdata = NSEC::new_cover_self(next.clone(), types.iter().copied());
                Record::from_rdata(name.clone(), ttl, rdata).into_record_rdata()
            })
            .collect();

        self.add_records(records)
    }

    fn nsec3_zone(
        &mut self,
        hash_algorithm: Nsec3HashAlgorithm,
        salt: &[u8],
        iterations: u16,
        opt_out: bool,
    ) -> DnsSecResult<()> {
        let origin = self.zone.origin().clone();
        let cuts = Cuts::find(&self.zone);
        let mut names = chain_names(&self.zone, &cuts);
        names
            .entry(origin.clone())
            .or_default()
            .insert(RecordType::NSEC3PARAM);

        // Opt-out leaves insecure delegations out of the chain.
        if opt_out {
            names.retain(|name, types| {
                cuts.position(name) != Position::Cut || types.contains(&RecordType::DS)
            });
        }

        // Empty non-terminals are part of an NSEC3 chain, with no types.
        for name in names.keys().cloned().collect::<Vec<_>>() {
            let mut parent = name.base_name();
            while parent.num_labels() > origin.num_labels() {
                names.entry(parent.clone()).or_default();
                parent = parent.base_name();
            }
        }

        let mut hashed = names
            .into_iter()
            .map(|(name, mut types)| {
                let position = cuts.position(&name);
                if types.iter().any(|&record_type| position.signs(record_type)) {
                    types.insert(RecordType::RRSIG);
                }
                let hash = hash_algorithm.hash(salt, &name, iterations)?;
                Ok((hash.as_ref().to_vec(), types))
            })
            .collect::<DnsSecResult<Vec<_>>>()?;
        hashed.sort_by(|(a, _), (b, _)| a.cmp(b));

        let ttl = self.negative_ttl();
        let next_hashes = hashed.iter().map(|(hash, _)| hash).cycle().skip(1);
        let mut records = Vec::with_capacity(hashed.len() + 1);
        for ((hash, types), next) in hashed.iter().zip(next_hashes) {
            let rdata = NSEC3::new(
                hash_algorithm,
                opt_out,
                iterations,
                salt.to_vec(),
                next.clone(),
                types.iter().copied(),
            );
            let owner = origin.prepend_label(data_encoding::BASE32_DNSSEC.encode(hash))?;
            records.push(Record::from_rdata(owner, ttl, rdata).into_record_rdata());
        }

        // The flags of NSEC3PARAM are always zero, even with opt-out (RFC 5155 section 4.1.2).
        let rdata = NSEC3PARAM::new(hash_algorithm, false, iterations, salt.to_vec());
        records.push(Record::from_rdata(origin, ttl, rdata).into_record_rdata());

        self.add_records(records)
    }

    fn sign_zone(&mut self, now: Timestamp) -> DnsSecResult<()> {
        let cuts = Cuts::find(&self.zone);

        // `records_mut` borrows the whole zone, so sign copies and put them back.
        let signed = self
            .zone
            .records()
            .filter(|rrset| !rrset.is_empty())
            .filter(|rrset| cuts.position(rrset.name()).signs(rrset.record_type()))
            .map(|rrset| {
                let mut rrset = rrset.clone();
                sign_rrset(&self.zone, &mut rrset, &self.secure_keys, now)?;
                Ok(rrset)
            })
            .collect::<DnsSecResult<Vec<_>>>()?;

        for rrset in signed {
            self.zone.replace(rrset);
        }

        Ok(())
    }
}
