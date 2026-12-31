use std::borrow::Borrow;
use std::fmt;
use std::ops::{Deref, DerefMut, RangeBounds};
use std::sync::Arc;

use jiff::Timestamp;
use walnut_proto::dnssec::rdata::{DNSKEY, DNSSECRData, KEY};
use walnut_proto::dnssec::{DnsSecError, DnssecSigner, Nsec3HashAlgorithm};
use walnut_proto::op::ResponseCode;
use walnut_proto::rr::{DNSClass, Name, RData, RrKey, SerialNumber, TSigner};

use super::{Lookup, Records, Update, ZoneInfo};
use crate::authority::Journal;
use crate::catalog::CatalogError;
use crate::messages::server::{Decoded, UpdateRequest as _};
use walnut_proto::op::Message;
use walnut_proto::rr::{Mismatch, Record, RecordSet, TimeToLive};

mod authorize;
mod prerequisites;
mod sign;
mod update;

/// Dummy implementation for disabling journaling.
#[async_trait::async_trait]
impl<Z> Journal<Z> for () {
    async fn insert_records(&self, _zone: &Z, _records: &[Record]) -> Result<(), CatalogError> {
        Ok(())
    }

    async fn upsert_zone(&self, _zone: &Z) -> Result<(), CatalogError> {
        Ok(())
    }
}

/// Error type for DNSSEC zone operations
///
/// This error type unifies various errors that can occur during DNSSEC zone
/// operations, including record mismatches and cryptographic errors.
#[derive(Debug, thiserror::Error)]
pub enum DnsSecZoneError {
    /// Record mismatch error (e.g., name/type mismatch)
    #[error(transparent)]
    Mismatch(#[from] Mismatch),

    /// DNSSEC cryptographic error
    #[error(transparent)]
    DnsSec(#[from] DnsSecError),
}

/// DNSSEC-enabled DNS zone authority
///
/// DNSSecZone wraps a regular zone authority and adds DNSSEC capabilities,
/// including automatic zone signing, NSEC/NSEC3 generation, and DNS UPDATE
/// authorization using cryptographic signatures.
///
/// The zone supports:
/// - Automatic DNSSEC signing with configured keys
/// - NSEC and NSEC3 non-existence proofs
/// - SIG(0) authenticated DNS updates
/// - Operation journaling for auditing and recovery
/// - Configurable DNSSEC settings
#[derive(Clone)]
pub struct DnsSecZone<Z> {
    zone: Z,
    nx_proof_kind: Option<NxProofKind>,
    allow_update: bool,
    is_dnssec_enabled: bool,
    // Private key mapped to the Record of the DNSKey
    //  TODO: these private_keys should be stored securely. Ideally, we have keys only stored per
    //   server instance, but that requires requesting updates from the parent zone, which may or
    //   may not support dynamic updates to register the new key... Hickory DNS will provide support
    //   for this, in some form, perhaps alternate root zones...
    secure_keys: Vec<DnssecSigner>,
    published_keys: Vec<DNSKEY>,
    tsig_signers: Vec<TSigner>,
    journal: Option<Arc<dyn Journal<Self> + Send + Sync + 'static>>,
}

impl<Z> From<Z> for DnsSecZone<Z>
where
    Z: ZoneInfo,
{
    fn from(value: Z) -> Self {
        DnsSecZone::new(value)
    }
}

impl<Z> Deref for DnsSecZone<Z> {
    type Target = Z;

    fn deref(&self) -> &Self::Target {
        &self.zone
    }
}

impl<Z> DerefMut for DnsSecZone<Z> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.zone
    }
}

impl<Z> AsRef<Z> for DnsSecZone<Z> {
    fn as_ref(&self) -> &Z {
        &self.zone
    }
}

impl<Z: ZoneInfo + fmt::Debug> fmt::Debug for DnsSecZone<Z> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DNSSecZone")
            .field("zone", &self.zone)
            .field("nx_proof_kind", &self.nx_proof_kind)
            .finish()
    }
}

impl<Z> DnsSecZone<Z>
where
    Z: ZoneInfo,
{
    /// Create a new DNSSEC zone from a regular zone
    ///
    /// Wraps an existing zone with DNSSEC capabilities. The zone starts
    /// with DNSSEC enabled but no signing keys configured.
    ///
    /// # Arguments
    ///
    /// * `zone` - The zone to wrap with DNSSEC capabilities
    ///
    /// # Returns
    ///
    /// A new DNSSEC-enabled zone
    pub fn new(zone: Z) -> Self {
        Self {
            zone,
            nx_proof_kind: Some(NxProofKind::Nsec),
            allow_update: false,
            is_dnssec_enabled: true,
            secure_keys: Vec::new(),
            published_keys: Vec::new(),
            tsig_signers: Vec::new(),
            journal: None,
        }
    }

    /// Get the non-existence proof type for this zone
    ///
    /// Returns the type of non-existence proof (NSEC or NSEC3) used by this zone,
    /// or None if no non-existence proofs are configured.
    ///
    /// # Returns
    ///
    /// The non-existence proof configuration
    pub fn nx_proof_kind(&self) -> Option<&NxProofKind> {
        self.nx_proof_kind.as_ref()
    }

    /// Set the non-existence proof type for this zone
    ///
    /// Configures the type of non-existence proof to use. NSEC provides
    /// simple non-existence proofs, while NSEC3 provides hashed proofs
    /// that don't reveal zone contents.
    ///
    /// # Arguments
    ///
    /// * `kind` - The non-existence proof type to use
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_nx_proof_kind(&mut self, kind: Option<NxProofKind>) -> &mut Self {
        self.nx_proof_kind = kind;
        self
    }

    /// Check if DNSSEC is enabled for this zone
    ///
    /// Returns whether DNSSEC signing and validation is enabled.
    /// When disabled, the zone behaves like a regular DNS zone.
    ///
    /// # Returns
    ///
    /// `true` if DNSSEC is enabled
    pub fn dnssec_enabled(&self) -> bool {
        self.is_dnssec_enabled
    }

    /// Enable or disable DNSSEC for this zone
    ///
    /// Controls whether the zone performs DNSSEC signing and validation.
    /// When disabled, the zone operates as a regular DNS zone.
    ///
    /// # Arguments
    ///
    /// * `enabled` - Whether to enable DNSSEC
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_dnssec_enabled(&mut self, enabled: bool) -> &mut Self {
        self.is_dnssec_enabled = enabled;
        self
    }

    /// Check if DNS updates are allowed for this zone
    ///
    /// Returns whether this zone accepts DNS UPDATE requests.
    /// Updates must be cryptographically authenticated when enabled.
    ///
    /// # Returns
    ///
    /// `true` if updates are allowed
    pub fn allow_update(&self) -> bool {
        self.allow_update
    }

    /// Enable or disable DNS updates for this zone
    ///
    /// Controls whether the zone accepts DNS UPDATE requests.
    /// When enabled, updates must be cryptographically authenticated
    /// using SIG(0) signatures.
    ///
    /// # Arguments
    ///
    /// * `allow_update` - Whether to allow updates
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_allow_update(&mut self, allow_update: bool) -> &mut Self {
        self.allow_update = allow_update;
        self
    }

    /// Set a journal for recording DNS operations
    ///
    /// Configures a journal to record DNS operations for auditing
    /// and recovery purposes. The journal will log all record insertions
    /// and zone updates.
    ///
    /// # Arguments
    ///
    /// * `journal` - The journal implementation to use
    ///
    /// # Returns
    ///
    /// A mutable reference to this zone for method chaining
    pub fn set_journal<J>(&mut self, journal: J) -> &mut Self
    where
        J: Journal<Self> + Send + Sync + 'static,
    {
        self.journal = Some(Arc::new(journal));
        self
    }

    /// Persist the current zone state to the journal
    ///
    /// Records the complete current state of the zone to the journal
    /// if one is configured. This creates a checkpoint for recovery.
    ///
    /// # Returns
    ///
    /// Success or an error if journaling fails
    ///
    /// # Errors
    ///
    /// Returns an error if the journal backend fails
    pub async fn persist_to_journal(&self) -> Result<(), CatalogError> {
        if let Some(journal) = self.journal.as_ref() {
            journal.upsert_zone(self).await?;
        }

        Ok(())
    }
}

/// DNSSEC helper functions
impl<Z> DnsSecZone<Z>
where
    Z: ZoneInfo + Records + Lookup,
{
    /// Add an authentication key for DNS updates
    ///
    /// Adds a DNSSEC KEY record that can be used to authenticate
    /// DNS UPDATE requests using SIG(0) signatures.
    ///
    /// # Arguments
    ///
    /// * `name` - The name for the KEY record
    /// * `key` - The DNSSEC KEY record data
    /// * `ttl` - Time To Live for the KEY record
    ///
    /// # Returns
    ///
    /// `true` if the key was added successfully
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be added due to name/type mismatch
    pub fn add_update_auth_key(
        &mut self,
        name: Name,
        key: KEY,
        ttl: TimeToLive,
    ) -> Result<bool, Mismatch> {
        let rdata = RData::DNSSEC(DNSSECRData::KEY(key));
        let record = Record::from_rdata(name, ttl, rdata);

        let serial = self.zone.serial();
        self.zone.upsert(record, serial)
    }

    /// Add a zone signing key for DNSSEC
    ///
    /// Adds a cryptographic key that will be used to sign all records
    /// in this zone. The key is also added as a DNSKEY record in the zone.
    /// Multiple keys can be added for key rollover scenarios.
    ///
    /// # Arguments
    ///
    /// * `signer` - The signing key to add
    ///
    /// # Returns
    ///
    /// Success or an error if the key cannot be processed
    ///
    /// # Errors
    ///
    /// Returns an error if the key is invalid or cannot be added to the zone
    pub fn add_zone_signing_key(&mut self, signer: DnssecSigner) -> Result<(), DnsSecZoneError> {
        let zone_ttl = self.minimum_ttl();
        let dnskey = DNSKEY::from_key(&signer.key().to_public_key()?);
        let dnskey = Record::from_rdata(
            self.name().clone(),
            zone_ttl,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
        );

        // TODO: also generate the CDS and CDNSKEY
        let serial = self.serial();
        self.zone.upsert(dnskey, serial)?;
        self.secure_keys.push(signer);
        Ok(())
    }

    /// Publish a key in the DNSKEY RRset without signing with it: one which is about to
    /// be used, or whose signatures may still be cached. It appears when the zone is next
    /// signed.
    pub fn add_published_key(&mut self, dnskey: DNSKEY) {
        self.published_keys.push(dnskey);
    }

    /// Give back the wrapped zone.
    pub fn into_inner(self) -> Z {
        self.zone
    }
}

impl<Z> ZoneInfo for DnsSecZone<Z>
where
    Z: ZoneInfo,
{
    fn name(&self) -> &Name {
        self.zone.name()
    }

    fn origin(&self) -> &Name {
        self.zone.origin()
    }

    fn zone_type(&self) -> walnut_proto::rr::ZoneType {
        self.zone.zone_type()
    }

    fn is_axfr_allowed(&self) -> bool {
        self.zone.is_axfr_allowed()
    }

    fn dns_class(&self) -> DNSClass {
        self.zone.dns_class()
    }

    fn serial(&self) -> walnut_proto::rr::SerialNumber {
        self.zone.serial()
    }

    fn soa(&self) -> Option<&Record> {
        self.zone.soa()
    }

    fn increment_soa_serial(&mut self) -> walnut_proto::rr::SerialNumber {
        self.zone.increment_soa_serial()
    }

    fn minimum_ttl(&self) -> TimeToLive {
        self.zone.minimum_ttl()
    }
}

/// The records of the wrapped zone, so that a signed zone can be served from a
/// [`Catalog`](crate::Catalog) as it is.
///
/// Changing records this way does not sign them: call
/// [`secure_zone`](DnsSecZone::secure_zone) afterwards.
impl<Z> Records for DnsSecZone<Z>
where
    Z: Records,
{
    fn get(&self, key: &RrKey) -> Option<&RecordSet> {
        self.zone.get(key)
    }

    fn get_mut(&mut self, key: &RrKey) -> Option<&mut RecordSet> {
        self.zone.get_mut(key)
    }

    fn keys(&self) -> impl Iterator<Item = &RrKey> {
        self.zone.keys()
    }

    fn records(&self) -> impl Iterator<Item = &RecordSet> {
        self.zone.records()
    }

    fn records_reversed(&self) -> impl Iterator<Item = &RecordSet> {
        self.zone.records_reversed()
    }

    fn records_mut(&mut self) -> impl Iterator<Item = &mut RecordSet> {
        self.zone.records_mut()
    }

    fn upsert(&mut self, record: Record, serial: SerialNumber) -> Result<bool, Mismatch> {
        self.zone.upsert(record, serial)
    }

    fn remove(&mut self, key: &RrKey) -> Option<RecordSet> {
        self.zone.remove(key)
    }

    fn replace(&mut self, rrset: RecordSet) -> Option<RecordSet> {
        self.zone.replace(rrset)
    }

    fn range<T, R>(&self, range: R) -> impl Iterator<Item = (&RrKey, &RecordSet)>
    where
        T: Ord + ?Sized,
        RrKey: Borrow<T> + Ord,
        R: RangeBounds<T>,
    {
        self.zone.range(range)
    }
}

#[async_trait::async_trait]
impl<Z> Update for DnsSecZone<Z>
where
    Z: Update + Lookup + Records + Clone + Sync + Send + 'static,
{
    async fn update(&mut self, update: &Decoded<Message>) -> Result<bool, ResponseCode> {
        // the spec says to authorize after prereqs, seems better to auth first.
        // TODO: Pass TSigResponseContext back through everything?
        let (result, _ctx) = self.authorize(update, Timestamp::now()).await;
        result?;
        self.verify_prerequisites(update.prerequisites()).await?;
        self.pre_scan(update.updates()).await?;

        let mut updated_zone = self.clone();
        updated_zone.update_records(update.updates(), true).await?;

        Ok(true)
    }

    /// Return the NSEC records based on the given name
    ///
    /// # Arguments
    ///
    /// * `name` - given this name (i.e. the lookup name), return the NSEC record that is less than
    ///            this
    /// * `lookup_options` - Query-related lookup options (e.g., DNSSEC DO bit, supported hash
    ///                      algorithms, etc.)
    #[allow(unused_variables)]
    fn nx_proof_kind(&self) -> Option<&NxProofKind> {
        self.nx_proof_kind.as_ref()
    }
}

/// The kind of non-existence proof provided by the nameserver
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NxProofKind {
    /// Use NSEC
    #[default]
    Nsec,
    /// Use NSEC3
    Nsec3 {
        /// The algorithm used to hash the names.
        algorithm: Nsec3HashAlgorithm,
        /// The salt used for hashing.
        salt: Arc<[u8]>,
        /// The number of hashing iterations.
        iterations: u16,
        /// The Opt-Out flag.
        opt_out: bool,
    },
}

impl NxProofKind {
    /// NSEC3 with the parameters recommended by
    /// [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276): SHA-1, no additional
    /// iterations, no salt and no opt-out.
    pub fn nsec3() -> Self {
        NxProofKind::Nsec3 {
            algorithm: Nsec3HashAlgorithm::SHA1,
            salt: Arc::from([]),
            iterations: 0,
            opt_out: false,
        }
    }
}
