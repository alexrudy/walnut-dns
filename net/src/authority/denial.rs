//! Choosing the records which prove that something is not in a signed zone.
//!
//! Nothing here signs or synthesizes: a zone is signed ahead of time, and a proof is a
//! selection of the NSEC or NSEC3 records it already holds
//! ([RFC 4035 section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4035#section-3.1.3),
//! [RFC 5155 section 7.2](https://datatracker.ietf.org/doc/html/rfc5155#section-7.2)).
//!
//! Which names exist is decided by the caller. These functions only find the records
//! which say so.

use std::sync::Arc;

use walnut_proto::rr::{Name, RecordSet, RecordType, RrKey};

use super::{Records, ZoneInfo};

/// The chain of records a zone uses to deny existence.
enum Chain {
    Nsec,
    #[cfg(feature = "__dnssec")]
    Nsec3 {
        algorithm: walnut_proto::dnssec::Nsec3HashAlgorithm,
        salt: Vec<u8>,
        iterations: u16,
    },
}

/// The proofs available from one signed zone.
pub(super) struct Denial<'z, Z: ?Sized> {
    zone: &'z Z,
    chain: Chain,
}

/// The records of a proof, each included once.
type Proof = Vec<Arc<RecordSet>>;

fn add(proof: &mut Proof, rrset: Option<&RecordSet>) {
    if let Some(rrset) = rrset
        && !proof
            .iter()
            .any(|held| held.name() == rrset.name() && held.record_type() == rrset.record_type())
    {
        proof.push(Arc::new(rrset.clone()));
    }
}

/// The name one label below `encloser`, on the way to `name`.
#[cfg(feature = "__dnssec")]
fn next_closer(name: &Name, encloser: &Name) -> Name {
    let mut next = name.clone();
    while !next.is_root() && next.base_name() != *encloser {
        next = next.base_name();
    }
    next
}

impl<'z, Z> Denial<'z, Z>
where
    Z: Records + ZoneInfo + ?Sized,
{
    /// The proofs for `zone`, or `None` if it is not signed.
    ///
    /// This is read from the records themselves: a signed zone has a DNSKEY RRset at its
    /// apex, and either NSEC3PARAM or NSEC there.
    pub(super) fn new(zone: &'z Z) -> Option<Self> {
        let apex = |record_type| {
            zone.get(&RrKey::new(zone.origin().clone(), record_type))
                .filter(|rrset| !rrset.is_empty())
        };
        apex(RecordType::DNSKEY)?;

        #[cfg(feature = "__dnssec")]
        if let Some(rrset) = apex(RecordType::NSEC3PARAM) {
            use walnut_proto::dnssec::rdata::DNSSECRData;
            use walnut_proto::rr::RData;

            let chain = rrset
                .records(false)
                .find_map(|record| match record.rdata() {
                    RData::DNSSEC(DNSSECRData::NSEC3PARAM(params)) => Some(Chain::Nsec3 {
                        algorithm: params.hash_algorithm(),
                        salt: params.salt().to_vec(),
                        iterations: params.iterations(),
                    }),
                    _ => None,
                })?;
            return Some(Self { zone, chain });
        }

        apex(RecordType::NSEC)?;
        Some(Self {
            zone,
            chain: Chain::Nsec,
        })
    }

    /// `name` does not exist, and no wildcard answers for it. `encloser` is its nearest
    /// ancestor which does exist.
    pub(super) fn name_error(&self, name: &Name, encloser: &Name) -> Proof {
        let mut proof = Proof::new();
        let encloser = match self.chain {
            Chain::Nsec => {
                add(&mut proof, self.covering(name));
                encloser.clone()
            }
            #[cfg(feature = "__dnssec")]
            Chain::Nsec3 { .. } => self.closest_provable(&mut proof, name, encloser),
        };
        if let Ok(wildcard) = encloser.prepend_label("*") {
            add(&mut proof, self.covering(&wildcard));
        }
        proof
    }

    /// `name` exists, but not with the type asked for. This is also the proof that a
    /// delegation has no DS.
    pub(super) fn no_data(&self, name: &Name) -> Proof {
        let mut proof = Proof::new();
        if let Some(matching) = self.matching(name) {
            add(&mut proof, Some(matching));
            return proof;
        }

        match self.chain {
            // An empty non-terminal: the record which covers it names something below it.
            Chain::Nsec => add(&mut proof, self.covering(name)),
            // An insecure delegation which opt-out left out of the chain.
            #[cfg(feature = "__dnssec")]
            Chain::Nsec3 { .. } => {
                self.closest_provable(&mut proof, name, &name.base_name());
            }
        }
        proof
    }

    /// The answer for `name` was synthesized from the wildcard below `encloser`: there is
    /// nothing closer to `name` which should have answered instead.
    #[cfg_attr(not(feature = "__dnssec"), expect(unused_variables))]
    pub(super) fn wildcard_answer(&self, name: &Name, encloser: &Name) -> Proof {
        let mut proof = Proof::new();
        match self.chain {
            Chain::Nsec => add(&mut proof, self.covering(name)),
            // The RRSIG of the answer already says what the closest encloser is.
            #[cfg(feature = "__dnssec")]
            Chain::Nsec3 { .. } => {
                add(&mut proof, self.covering(&next_closer(name, encloser)));
            }
        }
        proof
    }

    /// `name` does not exist, and the wildcard which answers for it does not have the
    /// type asked for.
    pub(super) fn wildcard_no_data(&self, name: &Name, wildcard: &Name) -> Proof {
        let mut proof = Proof::new();
        match self.chain {
            Chain::Nsec => add(&mut proof, self.covering(name)),
            #[cfg(feature = "__dnssec")]
            Chain::Nsec3 { .. } => {
                self.closest_provable(&mut proof, name, &wildcard.base_name());
            }
        }
        for rrset in self.no_data(wildcard) {
            add(&mut proof, Some(&rrset));
        }
        proof
    }

    /// The NSEC3 closest encloser proof: the nearest ancestor which is in the chain, and
    /// that the name below it, towards `name`, is not. Returns that ancestor.
    #[cfg(feature = "__dnssec")]
    fn closest_provable(&self, proof: &mut Proof, name: &Name, encloser: &Name) -> Name {
        let mut encloser = encloser.clone();
        while encloser != *self.zone.origin()
            && !encloser.is_root()
            && self.matching(&encloser).is_none()
        {
            encloser = encloser.base_name();
        }
        add(proof, self.matching(&encloser));
        add(proof, self.covering(&next_closer(name, &encloser)));
        encloser
    }

    /// The record in the chain which belongs to `name`.
    fn matching(&self, name: &Name) -> Option<&'z RecordSet> {
        let (owner, record_type) = self.position(name)?;
        self.zone
            .get(&RrKey::new(owner, record_type))
            .filter(|rrset| !rrset.is_empty())
    }

    /// The record in the chain whose span includes `name`: the last one before it, or,
    /// since the chain is a circle, the last one of all.
    fn covering(&self, name: &Name) -> Option<&'z RecordSet> {
        let (target, record_type) = self.position(name)?;
        let chain = || {
            self.zone
                .records()
                .filter(move |rrset| rrset.record_type() == record_type && !rrset.is_empty())
        };
        chain()
            .filter(|rrset| *rrset.name() < target)
            .max_by(|a, b| a.name().cmp(b.name()))
            .or_else(|| chain().max_by(|a, b| a.name().cmp(b.name())))
    }

    /// Where `name` falls in the chain.
    fn position(&self, name: &Name) -> Option<(Name, RecordType)> {
        match &self.chain {
            Chain::Nsec => Some((name.clone(), RecordType::NSEC)),
            #[cfg(feature = "__dnssec")]
            Chain::Nsec3 {
                algorithm,
                salt,
                iterations,
            } => {
                let hash = algorithm.hash(salt, name, *iterations).ok()?;
                let label = data_encoding::BASE32_DNSSEC.encode(hash.as_ref());
                let owner = self.zone.origin().prepend_label(label).ok()?;
                Some((owner, RecordType::NSEC3))
            }
        }
    }
}
