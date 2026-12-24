use std::fmt;
use std::time::Duration;

use rustls_pki_types::PrivateKeyDer;
use walnut_proto::dnssec::crypto::{EcdsaSigningKey, signing_key_from_der};
use walnut_proto::dnssec::rdata::DNSKEY;
use walnut_proto::dnssec::{Algorithm, DnsSecResult, DnssecSigner, PublicKey, PublicKeyBuf};
use walnut_proto::rr::Name;
use zeroize::Zeroizing;

/// How long signatures are valid, unless a key says otherwise.
pub const DEFAULT_SIG_VALIDITY: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// What a key signs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyRole {
    /// A combined signing key, which signs everything. It has the flags of a
    /// key signing key (257).
    #[default]
    Combined,
    /// A key signing key (257). With a zone signing key of the same algorithm, it signs
    /// only the DNSKEY RRset.
    KeySigning,
    /// A zone signing key (256), which signs everything but the DNSKEY RRset.
    ZoneSigning,
}

impl KeyRole {
    /// The DNSKEY record data for a key in this role.
    pub fn dnskey(self, public_key: &dyn PublicKey) -> DNSKEY {
        match self {
            KeyRole::Combined | KeyRole::KeySigning => DNSKEY::from_key(public_key),
            KeyRole::ZoneSigning => DNSKEY::new(
                true,
                false,
                false,
                PublicKeyBuf::new(public_key.public_bytes().to_vec(), public_key.algorithm()),
            ),
        }
    }
}

/// DNSSEC cryptographic key for zone signing
///
/// DNSKey wraps cryptographic key material and provides the ability to create
/// DNSSEC signers for zone signing operations. It securely stores private key
/// data using zeroization to prevent key material from remaining in memory.
#[derive(Clone)]
pub struct DnsKey {
    key_data: Zeroizing<Box<[u8]>>,
    algorithm: Algorithm,
    role: KeyRole,
    sig_validity: Duration,
}

impl fmt::Debug for DnsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsKey")
            .field("algorithm", &self.algorithm)
            .field("role", &self.role)
            .field("sig_validity", &self.sig_validity)
            .finish()
    }
}

impl DnsKey {
    /// The private key, in the DER form it was made from. For sealing it into storage.
    pub(crate) fn private_der(&self) -> &[u8] {
        &self.key_data
    }

    /// The algorithm of generated keys: ECDSA P-256 with SHA-256 (13).
    pub const DEFAULT_ALGORITHM: Algorithm = Algorithm::ECDSAP256SHA256;

    /// Create a combined signing key from a private key in DER format.
    pub fn new(key_data: impl Into<Box<[u8]>>, algorithm: Algorithm) -> Self {
        Self {
            key_data: Zeroizing::new(key_data.into()),
            algorithm,
            role: KeyRole::default(),
            sig_validity: DEFAULT_SIG_VALIDITY,
        }
    }

    /// Generate a new key with the default algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be generated.
    pub fn generate(role: KeyRole) -> DnsSecResult<Self> {
        let der = EcdsaSigningKey::generate_pkcs8(Self::DEFAULT_ALGORITHM)?;
        Ok(Self::new(der.secret_pkcs8_der(), Self::DEFAULT_ALGORITHM).with_role(role))
    }

    /// Set what this key signs.
    pub fn with_role(mut self, role: KeyRole) -> Self {
        self.role = role;
        self
    }

    /// Set how long signatures made with this key are valid.
    pub fn with_sig_validity(mut self, sig_validity: Duration) -> Self {
        self.sig_validity = sig_validity;
        self
    }

    /// Make a signer for the zone called `name`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key data is not a private key for the algorithm.
    pub fn signer(&self, name: Name) -> DnsSecResult<DnssecSigner> {
        let private = PrivateKeyDer::try_from(self.key_data.as_ref())?;
        let key = signing_key_from_der(&private, self.algorithm)?;

        Ok(DnssecSigner::new(
            self.role.dnskey(&key.to_public_key()?),
            key,
            name,
            self.sig_validity,
        ))
    }
}
