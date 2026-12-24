//! DNS Authority implementation
//!
//! This module provides the core DNS authority functionality for the walnut-dns server.
//! It defines traits and structures for DNS zone management, record lookup, and query
//! processing that integrate with the hickory-dns server framework.
//!
//! # Core Components
//!
//! - [`ZoneInfo`] - Trait providing basic zone metadata and configuration
//! - [`Lookup`] - Trait for DNS record lookup and zone modification operations
//! - `DnsSecZone` - DNSSEC-enabled zone authority with cryptographic capabilities, with a DNSSEC feature
//!
//! # Features
//!
//! - Complete DNS query processing with CNAME resolution and wildcard support
//! - AXFR (zone transfer) support for zone replication
//! - DNS UPDATE operations with proper authorization
//! - DNSSEC signing and validation
//! - Flexible zone storage backends through trait abstraction
//! - Integration with hickory-dns server framework

use std::borrow::Borrow;
use std::collections::HashSet;
use std::ops::RangeBounds;
use std::sync::Arc;

use walnut_proto::op::{Query, ResponseCode};
use walnut_proto::rr::rdata::HINFO;
use walnut_proto::rr::{DNSClass, Name, RData, RecordType, RrKey};

use crate::catalog::CatalogError;
use crate::messages::server::Decoded;
use walnut_proto::op::Message;
use walnut_proto::rr::{Mismatch, Record, RecordSet, SerialNumber, TimeToLive, Zone, ZoneType};

mod denial;
#[cfg(feature = "__dnssec")]
pub mod dnssec;
pub(crate) mod edns;
pub(crate) mod error;
pub(crate) mod lookup;
pub(crate) mod zone;

use self::denial::Denial;
#[cfg(feature = "__dnssec")]
pub use self::dnssec::NxProofKind;
#[cfg(feature = "__dnssec")]
pub use self::dnssec::{DnsSecZone, DnsSecZoneError};
pub use self::error::LookupError;
pub use self::lookup::{AnyPolicy, LookupControlFlow, LookupOptions, LookupRecords};

pub(crate) type LookupChain<L, E = LookupError> =
    (LookupControlFlow<L, E>, Option<Vec<Arc<RecordSet>>>);

/// Provides basic information about a DNS Zone that can be used for lookups
///
/// This trait defines the essential metadata and properties of a DNS zone
/// that are required for DNS query processing and zone management operations.
/// It provides access to zone configuration, SOA records, and administrative
/// settings without exposing the internal zone data structure.
pub trait ZoneInfo {
    /// Get the zone name
    ///
    /// Returns the full domain name of this DNS zone.
    ///
    /// # Returns
    ///
    /// The zone's domain name
    fn name(&self) -> &Name;

    /// Get the zone origin name in lowercase
    ///
    /// Returns the zone origin as a Name, which is used for efficient
    /// DNS name comparisons and lookups.
    ///
    /// # Returns
    ///
    /// The zone's origin name in lowercase format
    fn origin(&self) -> &Name;

    /// Get the zone type
    ///
    /// Returns the type of this zone (Primary, Secondary, etc.) which
    /// determines how the zone behaves and what operations are allowed.
    ///
    /// # Returns
    ///
    /// The zone type (Primary, Secondary, Forward, etc.)
    fn zone_type(&self) -> ZoneType;

    /// Check if AXFR (zone transfer) is allowed
    ///
    /// Returns whether this zone permits AXFR requests, which allow
    /// clients to download the entire zone contents.
    ///
    /// # Returns
    ///
    /// `true` if AXFR is permitted, `false` otherwise
    fn is_axfr_allowed(&self) -> bool;

    /// Get the DNS class for this zone
    ///
    /// Returns the DNS class (typically IN for Internet) that this
    /// zone belongs to.
    ///
    /// # Returns
    ///
    /// The DNS class for this zone
    fn dns_class(&self) -> DNSClass;

    /// Get the current SOA serial number
    ///
    /// Returns the serial number from the zone's SOA record, which
    /// is used for change tracking and replication.
    ///
    /// # Returns
    ///
    /// The current SOA serial number
    fn serial(&self) -> SerialNumber;

    /// Get the SOA record for this zone
    ///
    /// Returns the Start of Authority record that contains essential
    /// zone metadata like serial number, refresh intervals, and
    /// responsible party information.
    ///
    /// # Returns
    ///
    /// The SOA record if present, None otherwise
    fn soa(&self) -> Option<&Record>;

    /// Increment the SOA serial number
    ///
    /// Increases the SOA serial number to indicate that the zone
    /// has been modified. This is essential for proper DNS replication
    /// and caching behavior.
    ///
    /// # Returns
    ///
    /// The new serial number after incrementing
    fn increment_soa_serial(&mut self) -> SerialNumber;

    /// Get the minimum TTL for this zone
    ///
    /// Returns the minimum time-to-live value that should be used
    /// for negative caching and other DNS operations in this zone.
    ///
    /// # Returns
    ///
    /// The minimum TTL value
    fn minimum_ttl(&self) -> TimeToLive;
}

pub trait Records {
    /// Get a record set by its key
    ///
    /// Retrieves a record set matching the specified name and type.
    ///
    /// # Arguments
    ///
    /// * `key` - The record key (name + type) to look up
    ///
    /// # Returns
    ///
    /// The record set if found, None otherwise
    fn get(&self, key: &RrKey) -> Option<&RecordSet>;

    /// Get a mutable reference to a record set by its key
    ///
    /// Retrieves a mutable record set matching the specified name and type,
    /// allowing for modifications to the record set.
    ///
    /// # Arguments
    ///
    /// * `key` - The record key (name + type) to look up
    ///
    /// # Returns
    ///
    /// A mutable reference to the record set if found, None otherwise
    fn get_mut(&mut self, key: &RrKey) -> Option<&mut RecordSet>;

    /// Get an iterator over all record keys in the zone
    ///
    /// Returns an iterator that yields all record keys (name + type pairs)
    /// stored in this zone.
    ///
    /// # Returns
    ///
    /// An iterator over record keys
    fn keys(&self) -> impl Iterator<Item = &RrKey>;

    /// Get an iterator over all record sets in the zone
    ///
    /// Returns an iterator that yields all record sets stored in this zone.
    ///
    /// # Returns
    ///
    /// An iterator over record sets
    fn records(&self) -> impl Iterator<Item = &RecordSet>;

    /// Get a reverse iterator over all record sets in the zone
    ///
    /// Returns a reverse iterator that yields all record sets stored in this zone,
    /// useful for AXFR operations that require specific ordering.
    ///
    /// # Returns
    ///
    /// A reverse iterator over record sets
    fn records_reversed(&self) -> impl Iterator<Item = &RecordSet>;

    /// Get a mutable iterator over all record sets in the zone
    ///
    /// Returns a mutable iterator that yields all record sets stored in this zone,
    /// allowing for batch modifications.
    ///
    /// # Returns
    ///
    /// A mutable iterator over record sets
    fn records_mut(&mut self) -> impl Iterator<Item = &mut RecordSet>;

    /// Insert or update a record in the zone
    ///
    /// Adds a new record to the zone or updates an existing record set.
    /// The operation respects DNS semantics for record replacement and
    /// CNAME exclusivity rules.
    ///
    /// # Arguments
    ///
    /// * `record` - The record to insert or update
    /// * `serial` - The serial number for this update operation
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the record was modified, `Ok(false)` if no change was made
    ///
    /// # Errors
    ///
    /// Returns `Mismatch` if the record conflicts with existing records
    /// (e.g., CNAME with other record types)
    fn upsert(&mut self, record: Record, serial: SerialNumber) -> Result<bool, Mismatch>;

    /// Remove a record set from the zone
    ///
    /// Removes all records matching the specified name and type.
    ///
    /// # Arguments
    ///
    /// * `key` - The record key (name + type) to remove
    ///
    /// # Returns
    ///
    /// The removed record set if it existed, None otherwise
    fn remove(&mut self, key: &RrKey) -> Option<RecordSet>;

    /// Replace a record set with a new one, returning the previous one if found.
    ///
    /// If the new record set has the same name and type as an existing record set,
    /// the existing record set is replaced with the new one and returned.
    /// If no matching record set is found, the new record set is inserted and None is returned.
    ///
    /// # Arguments
    ///
    /// * `rrset` - The new record set to replace the existing one
    ///
    /// # Returns
    ///
    /// The previous record set if it existed, None otherwise
    fn replace(&mut self, rrset: RecordSet) -> Option<RecordSet>;

    /// Get records within a specified range
    ///
    /// Returns an iterator over record keys and sets that fall within
    /// the specified range, useful for efficient range queries.
    ///
    /// # Arguments
    ///
    /// * `range` - The range bounds to search within
    ///
    /// # Returns
    ///
    /// An iterator over (key, record set) pairs within the range
    fn range<T, R>(&self, range: R) -> impl Iterator<Item = (&RrKey, &RecordSet)>
    where
        T: Ord + ?Sized,
        RrKey: Borrow<T> + Ord,
        R: RangeBounds<T>;
}

/// Provides DNS record lookup and modification capabilities for a zone
///
/// This trait extends ZoneInfo to provide the core functionality needed for
/// DNS query processing and zone updates. It defines methods for retrieving,
/// modifying, and managing DNS records within a zone.
///
/// The trait supports:
/// - Direct record access by name and type
/// - Record iteration and traversal
/// - Record insertion and deletion
/// - DNS query processing with CNAME resolution and wildcard support
#[async_trait::async_trait]
pub trait Lookup: ZoneInfo {
    /// Perform a DNS lookup against this zone
    ///
    /// Processes a DNS query by searching for matching records, handling
    /// CNAME resolution, wildcard expansion, and additional record lookup.
    /// This is the main entry point for DNS query processing.
    ///
    /// # Arguments
    ///
    /// * `name` - The domain name to look up
    /// * `query_type` - The record type to search for
    /// * `lookup_options` - Query options (DNSSEC, recursion, etc.)
    ///
    /// # Returns
    ///
    /// A lookup control flow indicating how the query should be processed
    async fn lookup(
        &self,
        name: &Name,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<LookupRecords>;

    /// The records which prove that a negative response from this zone is true, for its
    /// authority section: empty unless DNSSEC was asked for and the zone is signed.
    ///
    /// `name` and `query_type` are those of a lookup which found no records.
    async fn denial_of_existence(
        &self,
        _name: &Name,
        _query_type: RecordType,
        _lookup_options: LookupOptions,
    ) -> Vec<Arc<RecordSet>> {
        Vec::new()
    }

    /// Returns the SOA record for the zone
    async fn soa_secure(&self, lookup_options: LookupOptions) -> LookupControlFlow<LookupRecords> {
        self.lookup(self.origin(), RecordType::SOA, lookup_options)
            .await
    }

    /// Get the NS, NameServer, record for the zone
    async fn ns(&self, lookup_options: LookupOptions) -> LookupControlFlow<LookupRecords> {
        self.lookup(self.origin(), RecordType::NS, lookup_options)
            .await
    }
}

#[async_trait::async_trait]
impl<A> Lookup for A
where
    A: Records + ZoneInfo + Sync + 'static,
{
    async fn lookup(
        &self,
        name: &Name,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<LookupRecords> {
        let lz = LookupZone(self);
        lz.lookup(name, query_type, lookup_options).await
    }

    async fn denial_of_existence(
        &self,
        name: &Name,
        _query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> Vec<Arc<RecordSet>> {
        LookupZone(self).denial_of_existence(name, &lookup_options)
    }
}

#[async_trait::async_trait]
pub trait Search: Lookup + Sync {
    /// Using the specified query, perform a lookup against this zone.
    ///
    /// # Arguments
    ///
    /// * `request` - the query to perform the lookup with.
    /// * `lookup_options` - Query-related lookup options (e.g., DNSSEC DO bit, supported hash
    ///                      algorithms, etc.)
    ///
    /// # Return value
    ///
    /// A LookupControlFlow containing the lookup that should be returned to the client.
    #[tracing::instrument(skip_all, fields(query=%query.query_type()), level="trace")]
    async fn search(
        &self,
        query: &Query,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<LookupRecords> {
        let lookup_name = query.name();
        let record_type: RecordType = query.query_type();

        // if this is an AXFR zone transfer, verify that this is either the Secondary or Primary
        //  for AXFR the first and last record must be the SOA
        if RecordType::AXFR == record_type {
            // TODO: support more advanced AXFR options
            if !self.is_axfr_allowed() {
                tracing::trace!(
                    "AXFR requested for zone {} but is not permitted",
                    self.name()
                );
                return LookupControlFlow::Continue(Err(LookupError::from(ResponseCode::Refused)));
            }

            match self.zone_type() {
                ZoneType::Primary | ZoneType::Secondary => (),
                _ => {
                    tracing::trace!(
                        "AXFR requested for zone {} but zone is not Primary or Secondary",
                        self.name()
                    );
                    return LookupControlFlow::Continue(Err(LookupError::from(
                        ResponseCode::NXDomain,
                    )));
                }
            }
        }

        match record_type {
            RecordType::SOA => {
                tracing::trace!("SOA requested for zone {}", self.name());
                Lookup::lookup(self, ZoneInfo::origin(self), record_type, lookup_options).await
            }
            RecordType::AXFR => {
                tracing::trace!("AXFR requested for zone {}", self.name());
                // RFC 5936 section 2.2.1: a transfer is only valid for the apex of a zone.
                if lookup_name != ZoneInfo::origin(self) {
                    tracing::trace!("AXFR requested for {lookup_name}, which is not a zone apex");
                    return LookupControlFlow::Continue(Err(LookupError::from(
                        ResponseCode::NotAuth,
                    )));
                }
                Lookup::lookup(self, lookup_name, record_type, lookup_options).await
            }
            _ => {
                tracing::trace!(lookup=%lookup_name, "{record_type} requested for zone {}", self.name());
                Lookup::lookup(self, lookup_name, record_type, lookup_options).await
            }
        }
    }
}

impl<A> Search for A where A: Lookup + Sync {}

#[async_trait::async_trait]
pub trait Update: ZoneInfo {
    /// Takes the UpdateMessage, extracts the Records, and applies the changes to the record set.
    ///
    /// # Arguments
    ///
    /// * `update` - The `UpdateMessage` records will be extracted and used to perform the update
    ///              actions as specified in the above RFC.
    ///
    /// # Return value
    ///
    /// true if any of additions, updates or deletes were made to the zone, false otherwise. Err is
    ///  returned in the case of bad data, etc.
    ///
    /// # Specification
    ///
    /// [RFC 2136](https://tools.ietf.org/html/rfc2136), DNS Update, April 1997
    ///
    /// ```text
    ///
    /// 3.4 - Process Update Section
    ///
    ///   Next, the Update Section is processed as follows.
    ///
    /// 3.4.2 - Update
    ///
    ///   The Update Section is parsed into RRs and these RRs are processed in
    ///   order.
    ///
    /// 3.4.2.1. If any system failure (such as an out of memory condition,
    ///   or a hardware error in persistent storage) occurs during the
    ///   processing of this section, signal SERVFAIL to the requestor and undo
    ///   all updates applied to the zone during this transaction.
    ///
    /// 3.4.2.2. Any Update RR whose CLASS is the same as ZCLASS is added to
    ///   the zone.  In case of duplicate RDATAs (which for SOA RRs is always
    ///   the case, and for WKS RRs is the case if the ADDRESS and PROTOCOL
    ///   fields both match), the Zone RR is replaced by Update RR.  If the
    ///   TYPE is SOA and there is no Zone SOA RR, or the new SOA.SERIAL is
    ///   lower (according to [RFC1982]) than or equal to the current Zone SOA
    ///   RR's SOA.SERIAL, the Update RR is ignored.  In the case of a CNAME
    ///   Update RR and a non-CNAME Zone RRset or vice versa, ignore the CNAME
    ///   Update RR, otherwise replace the CNAME Zone RR with the CNAME Update
    ///   RR.
    ///
    /// 3.4.2.3. For any Update RR whose CLASS is ANY and whose TYPE is ANY,
    ///   all Zone RRs with the same NAME are deleted, unless the NAME is the
    ///   same as ZNAME in which case only those RRs whose TYPE is other than
    ///   SOA or NS are deleted.  For any Update RR whose CLASS is ANY and
    ///   whose TYPE is not ANY all Zone RRs with the same NAME and TYPE are
    ///   deleted, unless the NAME is the same as ZNAME in which case neither
    ///   SOA or NS RRs will be deleted.
    ///
    /// 3.4.2.4. For any Update RR whose class is NONE, any Zone RR whose
    ///   NAME, TYPE, RDATA and RDLENGTH are equal to the Update RR is deleted,
    ///   unless the NAME is the same as ZNAME and either the TYPE is SOA or
    ///   the TYPE is NS and the matching Zone RR is the only NS remaining in
    ///   the RRset, in which case this Update RR is ignored.
    ///
    /// 3.4.2.5. Signal NOERROR to the requestor.
    /// ```
    async fn update(&mut self, _update: &Decoded<Message>) -> Result<bool, ResponseCode>;

    #[cfg(feature = "__dnssec")]
    fn nx_proof_kind(&self) -> Option<&NxProofKind>;
}

#[async_trait::async_trait]
impl Update for Zone {
    async fn update(&mut self, _update: &Decoded<Message>) -> Result<bool, ResponseCode> {
        // No update for non-DNSSEC Zone
        if ZoneInfo::is_axfr_allowed(self) {
            tracing::warn!(origin=%ZoneInfo::origin(self), "No update for non-DNSSEC Zone");
        }
        Err(ResponseCode::NotImp)
    }

    #[cfg(feature = "__dnssec")]
    fn nx_proof_kind(&self) -> Option<&NxProofKind> {
        None
    }
}

struct LookupZone<'z, Z: ?Sized>(&'z Z);

impl<'z, Z> LookupZone<'z, Z>
where
    Z: Lookup + Records + ZoneInfo + Sync + ?Sized,
{
    #[tracing::instrument(level = "trace", skip_all, fields(query=%query_type))]
    async fn lookup(
        &self,
        name: &Name,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> LookupControlFlow<LookupRecords> {
        // Names at or below a delegation are not ours to answer: refer the client to the
        // child zone's nameservers. A transfer is always for the whole zone, so it is exempt.
        if query_type != RecordType::AXFR
            && ZoneInfo::zone_type(self.0).is_authoritative()
            && let Some(cut) = self.zone_cut(name, query_type)
        {
            tracing::trace!(%name, cut=%cut.name(), "name is delegated, referring");
            let proofs = self.delegation_proof(cut.name(), &lookup_options);
            let mut referral = self.referral(cut, lookup_options);
            referral.set_proofs(proofs);
            return LookupControlFlow::Continue(Ok(referral));
        }

        let mut proofs = Vec::new();
        let (result, additionals) = if query_type == RecordType::AXFR {
            self.lookup_axfr(lookup_options).await
        } else if query_type == RecordType::ANY {
            proofs = self.wildcard_proof(name, &lookup_options);
            self.lookup_any(name, lookup_options)
        } else if query_type == RecordType::RRSIG {
            proofs = self.wildcard_proof(name, &lookup_options);
            self.lookup_rrsigs(name, lookup_options)
        } else {
            let answer = self.lookup_records(name, query_type, lookup_options.clone());
            if let Some(rrset) = &answer {
                tracing::trace!(record=%rrset.record_type(), "Found {} records", rrset.len());
            }

            // A CNAME answers any other query type: follow the chain within this zone, and
            // put every link (and the final records, if we hold them) in the answer section.
            let chain = match &answer {
                Some(rrset)
                    if rrset.record_type() == RecordType::CNAME
                        && query_type != RecordType::CNAME =>
                {
                    self.cname_chain(rrset, query_type, lookup_options.clone())
                }
                _ => Vec::new(),
            };

            // Back up whatever was synthesized from a wildcard, and, if the chain ends
            // at something this zone says does not exist, that too.
            if let Some(first) = &answer {
                for rrset in std::iter::once(first).chain(&chain) {
                    proofs.extend(self.wildcard_proof(rrset.name(), &lookup_options));
                }
                let last = chain.last().unwrap_or(first);
                proofs.extend(self.chain_end_proof(last, query_type, &lookup_options));
            }

            // evaluate any cnames for additional inclusion
            let additional_records_chain_root: Option<(_, _)> = answer
                .as_ref()
                .filter(|_| chain.is_empty())
                .and_then(|rrset| maybe_next_name(rrset, query_type))
                .and_then(|(search_name, search_type)| {
                    self.additional_search(
                        name,
                        query_type,
                        search_name,
                        search_type,
                        lookup_options.clone(),
                    )
                    .map(|adds| (adds, search_type))
                });

            let (additionals, answer) = match (additional_records_chain_root, answer, query_type) {
                (Some((additionals, RecordType::ANAME)), Some(answer), RecordType::A)
                | (Some((additionals, RecordType::ANAME)), Some(answer), RecordType::AAAA) => {
                    // This should always be true...
                    debug_assert_eq!(answer.record_type(), RecordType::ANAME);
                    let last_rrset = additionals.last();
                    let last_ttl = last_rrset.map_or(TimeToLive::MAX, |rec| rec.ttl());
                    let rdatas: Option<Vec<_>> =
                        last_rrset.and_then(|rrset| match rrset.record_type() {
                            RecordType::A | RecordType::AAAA => Some(
                                rrset
                                    .records(false)
                                    .map(|record| record.rdata().clone())
                                    .collect(),
                            ),
                            _ => None,
                        });

                    let ttl = answer.ttl().min(last_ttl);
                    let mut new_answer = RecordSet::new(answer.name().clone(), query_type);
                    new_answer.set_ttl(ttl);
                    new_answer.set_dns_class(DNSClass::IN);
                    for rdata in rdatas.into_iter().flatten() {
                        new_answer.push(rdata).unwrap();
                    }

                    //TODO: New-answer needs to be re-signed for DNSSEC to work.
                    tracing::warn!("New answer created, need to re-sign it if DNSSEC is enabled");
                    let additionals = std::iter::once(answer).chain(additionals).collect();
                    (Some(additionals), Some(new_answer))
                }
                (Some((additionals, _)), answer, _) => (Some(additionals), answer),
                (None, answer, _) => (None, answer),
            };

            let answer = answer.map_or(
                LookupControlFlow::Continue(Err(LookupError::from(ResponseCode::NXDomain))),
                |rr_set| {
                    let rrsets = std::iter::once(rr_set).chain(chain).map(Arc::new).collect();
                    LookupControlFlow::Continue(Ok(LookupRecords::records(rrsets, lookup_options)))
                },
            );

            let additionals = additionals.map(|a| {
                tracing::trace!("Adding {} alternate lookup records", a.len());
                a.into_iter().map(Arc::new).collect()
            });

            (answer, additionals)
        };

        // This is annoying. The 1035 spec literally specifies that most DNS authorities would want to store
        //   records in a list except when there are a lot of records. But this makes indexed lookups by name+type
        //   always return empty sets. This is only important in the negative case, where other DNS authorities
        //   generally return NoError and no results when other types exist at the same name. bah.
        // TODO: can we get rid of this?
        use LookupControlFlow::*;
        let result = match result {
            Continue(Err(LookupError::ResponseCode(ResponseCode::NXDomain))) => {
                if self.name_exists(name) || self.wildcard_for(name).is_some() {
                    tracing::trace!("Other types exist at the same name: NameExists");
                    return Continue(Err(LookupError::NameExists));
                } else {
                    let code = if self.0.origin().zone_of(name) {
                        tracing::trace!(
                            "{} is the parent zone of {name}, but no records exist at the same name: NXDomain",
                            self.0.origin()
                        );
                        ResponseCode::NXDomain
                    } else {
                        tracing::trace!("{} is not the parent zone of {name}", self.0.origin());
                        ResponseCode::Refused
                    };
                    return Continue(Err(LookupError::from(code)));
                }
            }
            Continue(Err(e)) => return Continue(Err(e)),
            o => o,
        };

        result.map(|mut answers| {
            tracing::trace!(%name, "found {} records ({} additionals)", answers.len(), additionals.as_ref().map_or(0, |addl| addl.len()));
            answers.set_additionals(additionals.unwrap_or_default());
            answers.set_proofs(unique(proofs));
            answers
        })
    }

    /// Perform an AXFR, returning every record in the zone, bracketed by the SOA.
    async fn lookup_axfr(&self, lookup_options: LookupOptions) -> LookupChain<LookupRecords> {
        use LookupControlFlow::Continue;

        let records: Vec<Arc<RecordSet>> = self
            .0
            .records()
            .map(|rset| Arc::new(rset.clone()))
            .collect();
        tracing::trace!("Lookup AXFR {} records", records.len());

        let soa = match Lookup::soa_secure(self.0, lookup_options.clone()).await {
            Continue(Ok(res)) => res.unwrap_record(),
            _ => None,
        };

        let Some(soa) = soa else {
            tracing::error!(origin=%ZoneInfo::origin(self.0), "zone has no SOA, cannot transfer");
            return (
                Continue(Err(LookupError::from(ResponseCode::ServFail))),
                None,
            );
        };

        (
            Continue(Ok(LookupRecords::axfr(soa, records, lookup_options))),
            None,
        )
    }

    /// Perform an ANY lookup for the RRsets at `name`, subject to the ANY policy in
    /// the lookup options.
    ///
    /// If nothing is found at the name, this returns `NXDomain`, and the caller
    /// distinguishes between a name that doesn't exist and an empty non-terminal.
    fn lookup_any(&self, name: &Name, lookup_options: LookupOptions) -> LookupChain<LookupRecords> {
        use LookupControlFlow::Continue;

        let policy = lookup_options.any_policy();
        if policy == AnyPolicy::NotImp {
            return (Continue(Err(LookupError::from(ResponseCode::NotImp))), None);
        }

        let mut rrsets = self.rrsets_at(name);
        if rrsets.is_empty()
            && let Some(wildcard) = self.wildcard_for(name)
        {
            rrsets = self
                .rrsets_at(&wildcard)
                .into_iter()
                .map(|rrset| rrset.expand_wildcard(name.clone()))
                .collect();
        }

        if rrsets.is_empty() {
            return (
                Continue(Err(LookupError::from(ResponseCode::NXDomain))),
                None,
            );
        }

        // A made-up HINFO record has no signature, so a validator would reject it.
        let policy = match policy {
            AnyPolicy::Hinfo if self.signed(&lookup_options).is_some() => AnyPolicy::Minimal,
            policy => policy,
        };

        match policy {
            AnyPolicy::Full | AnyPolicy::NotImp => {}
            AnyPolicy::Minimal => rrsets.truncate(1),
            AnyPolicy::Hinfo => {
                let mut hinfo = RecordSet::new(name.clone(), RecordType::HINFO);
                hinfo.set_dns_class(ZoneInfo::dns_class(self.0));
                hinfo.set_ttl(TimeToLive::from(3600));
                // RFC 8482 section 4.2: CPU is "RFC8482", OS is empty.
                let _ = hinfo.push(RData::HINFO(HINFO::new("RFC8482".into(), String::new())));
                rrsets = vec![hinfo];
            }
        }
        tracing::trace!("Lookup ANY {} rrsets ({policy})", rrsets.len());

        (
            Continue(Ok(LookupRecords::any(
                rrsets.into_iter().map(Arc::new).collect(),
                name.clone(),
                lookup_options,
            ))),
            None,
        )
    }

    /// The signatures at `name`, of every RRset there.
    fn lookup_rrsigs(
        &self,
        name: &Name,
        lookup_options: LookupOptions,
    ) -> LookupChain<LookupRecords> {
        use LookupControlFlow::Continue;

        let mut rrsets = self.rrsets_at(name);
        if rrsets.is_empty()
            && let Some(wildcard) = self.wildcard_for(name)
        {
            rrsets = self
                .rrsets_at(&wildcard)
                .into_iter()
                .map(|rrset| rrset.expand_wildcard(name.clone()))
                .collect();
        }

        let mut signatures = RecordSet::new(name.clone(), RecordType::RRSIG);
        signatures.set_dns_class(ZoneInfo::dns_class(self.0));
        let serial = ZoneInfo::serial(self.0);
        for rrsig in rrsets.iter().flat_map(|rrset| rrset.rrsigs()) {
            if let Err(error) = signatures.insert(rrsig.clone(), serial) {
                tracing::warn!(%name, "misplaced signature: {error}");
            }
        }

        if signatures.is_empty() {
            return (
                Continue(Err(LookupError::from(ResponseCode::NXDomain))),
                None,
            );
        }

        (
            Continue(Ok(LookupRecords::records(
                vec![Arc::new(signatures)],
                lookup_options,
            ))),
            None,
        )
    }

    /// The proofs of this zone, if it is signed and they were asked for.
    fn signed(&self, lookup_options: &LookupOptions) -> Option<Denial<'z, Z>> {
        lookup_options
            .dnssec_ok()
            .then(|| Denial::new(self.0))
            .flatten()
    }

    /// See [`Lookup::denial_of_existence`].
    fn denial_of_existence(
        &self,
        name: &Name,
        lookup_options: &LookupOptions,
    ) -> Vec<Arc<RecordSet>> {
        let Some(denial) = self.signed(lookup_options) else {
            return Vec::new();
        };

        if self.name_exists(name) {
            denial.no_data(name)
        } else if let Some(wildcard) = self.wildcard_for(name) {
            denial.wildcard_no_data(name, &wildcard)
        } else if let Some(encloser) = self.closest_encloser(name) {
            denial.name_error(name, &encloser)
        } else {
            Vec::new()
        }
    }

    /// What a referral says about DS: the DS records of a secure delegation, or the proof
    /// that there are none.
    fn delegation_proof(&self, cut: &Name, lookup_options: &LookupOptions) -> Vec<Arc<RecordSet>> {
        let Some(denial) = self.signed(lookup_options) else {
            return Vec::new();
        };
        match self.0.get(&RrKey::new(cut.clone(), RecordType::DS)) {
            Some(ds) if !ds.is_empty() => vec![Arc::new(ds.clone())],
            _ => denial.no_data(cut),
        }
    }

    /// The proof which goes with an answer for `name`, if a wildcard synthesized it.
    fn wildcard_proof(&self, name: &Name, lookup_options: &LookupOptions) -> Vec<Arc<RecordSet>> {
        match (self.signed(lookup_options), self.wildcard_for(name)) {
            (Some(denial), Some(wildcard)) => denial.wildcard_answer(name, &wildcard.base_name()),
            _ => Vec::new(),
        }
    }

    /// A CNAME chain may end at a name or type which this zone does not hold. A signed
    /// zone says so, with the same records as a negative response.
    fn chain_end_proof(
        &self,
        last: &RecordSet,
        query_type: RecordType,
        lookup_options: &LookupOptions,
    ) -> Vec<Arc<RecordSet>> {
        let origin = ZoneInfo::origin(self.0);
        let target = match maybe_next_name(last, query_type) {
            Some((target, RecordType::CNAME)) if query_type != RecordType::CNAME => target,
            _ => return Vec::new(),
        };
        if self.signed(lookup_options).is_none()
            || !origin.zone_of(&target)
            || self.zone_cut(&target, query_type).is_some()
            || self
                .lookup_records(&target, query_type, lookup_options.clone())
                .is_some()
        {
            return Vec::new();
        }

        let soa = self.0.get(&RrKey::new(origin.clone(), RecordType::SOA));
        soa.map(|soa| Arc::new(soa.clone()))
            .into_iter()
            .chain(self.denial_of_existence(&target, lookup_options))
            .collect()
    }

    /// The delegation which covers `name`, if there is one: the NS RRset at the zone cut.
    ///
    /// A zone cut is a name below the apex which has NS records. If cuts are nested, the
    /// one closest to the apex wins, since everything below it belongs to the child zone.
    /// A query for DS at the cut itself is not covered, because the DS record lives in
    /// the parent zone ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035#section-3.1.4.1)).
    fn zone_cut(&self, name: &Name, query_type: RecordType) -> Option<RecordSet> {
        let origin = ZoneInfo::origin(self.0);
        if !origin.zone_of(name) {
            return None;
        }

        let mut cut = None;
        let mut candidate = name.clone();
        while candidate != *origin && origin.zone_of(&candidate) {
            let ds_at_cut = query_type == RecordType::DS && candidate == *name;
            if !ds_at_cut
                && let Some(ns) = self
                    .rrsets_at(&candidate)
                    .into_iter()
                    .find(|rrset| rrset.record_type() == RecordType::NS)
            {
                cut = Some(ns);
            }
            candidate = candidate.base_name();
        }
        cut
    }

    /// Build a referral for a zone cut, including glue for any of its nameservers
    /// which have addresses in this zone.
    ///
    /// Glue is looked up directly, never through wildcards, since a synthesized address
    /// would be a lie about a nameserver.
    fn referral(&self, ns: RecordSet, lookup_options: LookupOptions) -> LookupRecords {
        let origin = ZoneInfo::origin(self.0);

        let mut glue: Vec<Arc<RecordSet>> = Vec::new();
        for record in ns.records(false) {
            let Some(target) = record.data().as_ns().map(|ns| &ns.0) else {
                continue;
            };
            if !origin.zone_of(target) {
                continue;
            }
            for rrset in self.rrsets_at(target) {
                if matches!(rrset.record_type(), RecordType::A | RecordType::AAAA)
                    && !glue.iter().any(|g| **g == rrset)
                {
                    glue.push(Arc::new(rrset));
                }
            }
        }

        LookupRecords::referral(Arc::new(ns), glue, lookup_options)
    }

    /// All of the RRsets at exactly this name.
    fn rrsets_at(&self, name: &Name) -> Vec<RecordSet> {
        let start = RrKey::new(name.clone(), RecordType::Unknown(u16::MIN));
        let end = RrKey::new(name.clone(), RecordType::Unknown(u16::MAX));
        self.0
            .range(&start..=&end)
            .filter(|(_, rrset)| is_data(rrset))
            .map(|(_, rrset)| rrset.clone())
            .collect()
    }

    /// Whether this name exists in the zone: it has records itself, or is an
    /// empty non-terminal with records below it.
    ///
    /// RRsets which have had all of their records removed (by an update) are
    /// still stored, but do not make a name exist.
    fn name_exists(&self, name: &Name) -> bool {
        self.0
            .records()
            .any(|rrset| is_data(rrset) && (rrset.name() == name || name.zone_of(rrset.name())))
    }

    /// The wildcard name which synthesizes answers for `name`, if there is one.
    ///
    /// Per [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592#section-3.3.1),
    /// a wildcard applies only if the name does not exist at all, and only the wildcard
    /// directly below the *closest encloser* (the nearest existing ancestor) counts.
    fn wildcard_for(&self, name: &Name) -> Option<Name> {
        // if this is a wildcard or a root, both should break continued lookups
        if name.is_wildcard() || name.is_root() || self.name_exists(name) {
            return None;
        }

        // The wildcard is `*` prepended to the closest encloser. (`Name::into_wildcard`
        // would instead replace the encloser's first label.) It may itself be an empty
        // non-terminal, which answers with no data rather than not at all.
        let wildcard = self.closest_encloser(name)?.prepend_label("*").ok()?;
        self.name_exists(&wildcard).then_some(wildcard)
    }

    /// The nearest ancestor of `name` which exists in this zone.
    fn closest_encloser(&self, name: &Name) -> Option<Name> {
        let origin = ZoneInfo::origin(self.0);
        if name.is_root() || !origin.zone_of(name) {
            return None;
        }

        let mut encloser = name.base_name();
        while !self.name_exists(&encloser) {
            if encloser.is_root() || !origin.zone_of(&encloser) {
                return None;
            }
            encloser = encloser.base_name();
        }
        origin.zone_of(&encloser).then_some(encloser)
    }

    /// Perform a direct lookup for a set of records matching the query type
    fn lookup_records(
        &self,
        name: &Name,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> Option<RecordSet> {
        self.lookup_record(name, query_type, lookup_options.clone())
            .cloned()
            .or_else(|| {
                tracing::trace!("No direct record found");
                self.lookup_wildcard(name, query_type, lookup_options)
            })
    }

    #[tracing::instrument("lookup_record", skip_all, fields(name=%name, query=%query_type), level = "trace")]
    fn lookup_record(
        &self,
        name: &Name,
        query_type: RecordType,
        _lookup_options: LookupOptions,
    ) -> Option<&RecordSet> {
        tracing::trace!("Lookup {name} {query_type}");
        // this range covers all the records for any of the RecordTypes at a given label.
        let start_range_key = RrKey::new(name.clone(), RecordType::Unknown(u16::MIN));
        let end_range_key = RrKey::new(name.clone(), RecordType::Unknown(u16::MAX));

        fn aname_covers_type(key_type: RecordType, query_type: RecordType) -> bool {
            (query_type == RecordType::A || query_type == RecordType::AAAA)
                && key_type == RecordType::ANAME
        }

        {
            self.0
            .range(&start_range_key..=&end_range_key)
            .filter(|(_, rr_set)| is_data(rr_set))
            // remember CNAME can be the only record at a particular label
            .find(|(key, _)| {
                key.record_type == query_type
                    || key.record_type == RecordType::CNAME
                    || aname_covers_type(key.record_type, query_type)
            })
            .map(|(_key, rr_set)| rr_set)
            .inspect(
                |rr_set| tracing::trace!(record=%rr_set.record_type(), "Found {} records", rr_set.len()),
            )
        }
    }

    #[tracing::instrument("wildcard", skip_all, level = "trace")]
    fn lookup_wildcard(
        &self,
        name: &Name,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> Option<RecordSet> {
        let wildcard = self.wildcard_for(name)?;
        tracing::debug!("Wildcard lookup for {name} via {wildcard}");

        let rrset = self.lookup_record(&wildcard, query_type, lookup_options)?;

        // we need to change the name to the query name in the result set since this was a wildcard
        Some(rrset.expand_wildcard(name.clone()))
    }

    /// Follow a CNAME held in this zone to the records it points at.
    ///
    /// Returns the rest of the chain after `first`: further CNAMEs, then the final records of
    /// `query_type` if the chain ends inside this zone. The chain stops at a name this zone does
    /// not hold, at a loop, or after [`MAX_CNAME_CHAIN`] links.
    fn cname_chain(
        &self,
        first: &RecordSet,
        query_type: RecordType,
        lookup_options: LookupOptions,
    ) -> Vec<RecordSet> {
        let mut seen = HashSet::new();
        seen.insert(first.name().clone());
        let mut chain: Vec<RecordSet> = Vec::new();
        let mut next = maybe_next_name(first, query_type).map(|(name, _)| name);

        while let Some(name) = next.take() {
            if chain.len() >= MAX_CNAME_CHAIN || !seen.insert(name.clone()) {
                break;
            }
            // Below a delegation we only have glue, which is not an answer.
            if ZoneInfo::zone_type(self.0).is_authoritative()
                && self.zone_cut(&name, query_type).is_some()
            {
                break;
            }
            let Some(rrset) = self.lookup_records(&name, query_type, lookup_options.clone()) else {
                break;
            };
            if rrset.record_type() == RecordType::CNAME {
                next = maybe_next_name(&rrset, query_type).map(|(name, _)| name);
            }
            chain.push(rrset);
        }
        chain
    }

    #[tracing::instrument("additional_search", skip_all, fields(name=%original_name, query=%original_query_type), level = "trace")]
    fn additional_search(
        &self,
        original_name: &Name,
        original_query_type: RecordType,
        next_name: Name,
        _search_type: RecordType,
        lookup_options: LookupOptions,
    ) -> Option<Vec<RecordSet>> {
        tracing::trace!(
            "Additional search for name: {}, query type: {:?}",
            next_name,
            original_query_type
        );
        let mut additionals = Vec::new();
        let mut query_types_arr = [original_query_type; 2];
        let query_types: &[RecordType] = match original_query_type {
            RecordType::ANAME | RecordType::NS | RecordType::MX | RecordType::SRV => {
                query_types_arr = [RecordType::A, RecordType::AAAA];
                &query_types_arr[..]
            }
            _ => &query_types_arr[..1],
        };

        for query_type in query_types {
            let mut names = HashSet::new();
            if query_type == &original_query_type {
                names.insert(original_name.clone());
            }

            let mut next_name = Some(next_name.clone());
            while let Some(search) = next_name.take() {
                // If we've already looked up this name then bail out.
                if names.contains(&search) {
                    break;
                }

                let additional = self.lookup_records(&search, *query_type, lookup_options.clone());
                names.insert(search);

                if let Some(additional) = additional {
                    // assuming no crazy long chains...
                    if !additionals.contains(&additional) {
                        tracing::trace!(record=%additional.record_type(), n=additional.len(), "Adding additional records");
                        additionals.push(additional.clone());
                    }

                    next_name = maybe_next_name(&additional, *query_type).map(|(name, _)| name);
                }
            }
        }

        if !additionals.is_empty() {
            tracing::trace!("Additional search found {} records", additionals.len());
            Some(additionals)
        } else {
            tracing::trace!("No additional seach found");
            None
        }
    }
}

/// Whether an RRset makes its owner a name which can be looked up.
///
/// An NSEC3 record sits at the hash of some other name, and a query for the hash name
/// must be treated as if it were not there
/// ([RFC 5155 section 7.2.8](https://datatracker.ietf.org/doc/html/rfc5155#section-7.2.8)).
fn is_data(rrset: &RecordSet) -> bool {
    !rrset.is_empty() && rrset.record_type() != RecordType::NSEC3
}

/// Drop RRsets which appear more than once, keeping the order.
fn unique(rrsets: Vec<Arc<RecordSet>>) -> Vec<Arc<RecordSet>> {
    let mut seen = HashSet::new();
    rrsets
        .into_iter()
        .filter(|rrset| seen.insert(rrset.rrkey()))
        .collect()
}

/// The most CNAMEs followed for one answer, so that a long chain cannot be used to amplify.
const MAX_CNAME_CHAIN: usize = 8;

/// Gets the next search name, and returns the RecordType that it originated from
fn maybe_next_name(record_set: &RecordSet, query_type: RecordType) -> Option<(Name, RecordType)> {
    match (record_set.record_type(), query_type) {
        // ANAME is similar to CNAME,
        //  unlike CNAME, it is only something that continue to additional processing if the
        //  the query was for address (A, AAAA, or ANAME itself) record types.
        (t @ RecordType::ANAME, RecordType::A)
        | (t @ RecordType::ANAME, RecordType::AAAA)
        | (t @ RecordType::ANAME, RecordType::ANAME) => record_set
            .records(/* without rrsigs */ false)
            .next()
            .map(Record::data)
            .and_then(RData::as_aname)
            .map(|aname| aname.0.clone())
            .map(|name| (name, t)),
        (t @ RecordType::NS, RecordType::NS) => record_set
            .records(/* without rrsigs */ false)
            .next()
            .map(Record::data)
            .and_then(RData::as_ns)
            .map(|ns| ns.0.clone())
            .map(|name| (name, t)),
        // CNAME will continue to additional processing for any query type
        (t @ RecordType::CNAME, _) => record_set
            .records(/* without rrsigs */ false)
            .next()
            .map(Record::data)
            .and_then(RData::as_cname)
            .map(|cname| cname.0.clone())
            .map(|name| (name, t)),
        (t @ RecordType::MX, RecordType::MX) => record_set
            .records(/* without rrsigs */ false)
            .next()
            .map(Record::data)
            .and_then(RData::as_mx)
            .map(|mx| mx.exchange.clone())
            .map(|name| (name, t)),
        (t @ RecordType::SRV, RecordType::SRV) => record_set
            .records(/* without rrsigs */ false)
            .next()
            .map(Record::data)
            .and_then(RData::as_srv)
            .map(|srv| srv.target.clone())
            .map(|name| (name, t)),
        // other additional collectors can be added here can be added here
        _ => None,
    }
}

/// Trait for journaling DNS zone operations
///
/// The Journal trait provides an interface for recording DNS operations
/// such as record insertions and zone updates. This is useful for auditing,
/// replication, and maintaining operation history.
#[async_trait::async_trait]
pub trait Journal<Z> {
    /// Record the insertion of DNS records
    ///
    /// Logs the insertion of one or more DNS records into the specified zone.
    /// This is typically called during DNS UPDATE operations.
    ///
    /// # Arguments
    ///
    /// * `zone` - The zone where records are being inserted
    /// * `records` - The records being inserted
    ///
    /// # Returns
    ///
    /// Success or an error if the operation cannot be journaled
    ///
    /// # Errors
    ///
    /// Returns an error if the journal backend fails
    async fn insert_records(&self, zone: &Z, records: &[Record]) -> Result<(), CatalogError>;

    /// Record the update of a DNS zone
    ///
    /// Logs the complete state of a zone after an update operation.
    /// This creates a checkpoint that can be used for recovery.
    ///
    /// # Arguments
    ///
    /// * `zone` - The zone being updated
    ///
    /// # Returns
    ///
    /// Success or an error if the operation cannot be journaled
    ///
    /// # Errors
    ///
    /// Returns an error if the journal backend fails
    async fn upsert_zone(&self, zone: &Z) -> Result<(), CatalogError>;
}
