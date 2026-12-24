//! Signing keys and settings, stored beside the zones they belong to.
//!
//! A zone and its keys move and back up together. So that a copy of the database is not
//! also a copy of the keys, each private key is sealed with a master key which is kept
//! somewhere else, behind [`KeyProvider`].

use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension as _, Row, named_params};
use walnut_proto::dnssec::rdata::DNSKEY;
use walnut_proto::dnssec::{
    Algorithm, DnsSecError, DnssecSigner, Nsec3HashAlgorithm, PublicKey as _, PublicKeyBuf,
};
use walnut_proto::rr::{Name, SqlTimestamp, ZoneID};
use zeroize::Zeroizing;

#[cfg(all(feature = "dnssec-aws-lc-rs", not(feature = "dnssec-ring")))]
use aws_lc_rs as crypto;
#[cfg(feature = "dnssec-ring")]
use ring as crypto;

use crypto::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use crypto::rand::{SecureRandom as _, SystemRandom};

use super::{DEFAULT_SIG_VALIDITY, DnsKey, KeyRole};
use crate::authority::NxProofKind;

/// A problem with a master key, or with a key sealed by one.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The master key file could not be read or written.
    #[error("master key file {path}: {source}")]
    File {
        /// The file.
        path: String,
        /// What went wrong.
        source: std::io::Error,
    },
    /// The master key file is not a master key.
    #[error("master key file {0} does not hold a base64 key of 32 bytes")]
    Format(String),
    /// Others can read the master key.
    #[error("master key file {0} can be read by others: it must have mode 0600 or 0400")]
    Exposed(String),
    /// A key was sealed by a different master key.
    #[error("the signing key was sealed with master key {needed}, not {held}")]
    WrongMasterKey {
        /// The ID of the master key which sealed it.
        needed: String,
        /// The ID of the one we have.
        held: String,
    },
    /// Sealing or unsealing failed: the stored key has been altered or moved.
    #[error("could not seal or unseal a signing key: it is damaged, or not where it was stored")]
    Seal,
}

/// A private key as it is stored.
#[derive(Debug, Clone)]
pub struct SealedKey {
    /// Which master key sealed it.
    pub kek_id: String,
    /// The nonce used to seal it.
    pub nonce: Vec<u8>,
    /// The encrypted key, and its authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Seals private keys for storage, and opens them again.
///
/// `context` is authenticated but not stored: a key only opens with the context it was
/// sealed with, so a ciphertext cannot be moved from one row to another.
pub trait KeyProvider: fmt::Debug + Send + Sync {
    /// Encrypt a private key.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be encrypted.
    fn seal(&self, context: &[u8], plaintext: &[u8]) -> Result<SealedKey, KeyError>;

    /// Decrypt a private key.
    ///
    /// # Errors
    ///
    /// Returns an error if this provider did not seal it, or it has been altered.
    fn unseal(&self, context: &[u8], sealed: &SealedKey) -> Result<Zeroizing<Vec<u8>>, KeyError>;
}

const MASTER_KEY_LEN: usize = 32;

/// A master key held in memory, used with AES-256-GCM. Usually read from a file.
pub struct MasterKey {
    key: LessSafeKey,
    id: String,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl MasterKey {
    /// A master key with these bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be set up.
    pub fn from_bytes(bytes: &[u8; MASTER_KEY_LEN]) -> Result<Self, KeyError> {
        let key = UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| KeyError::Seal)?;

        // Names the key without giving it away, to say which one a row needs.
        let mut digest = crypto::digest::Context::new(&crypto::digest::SHA256);
        digest.update(b"walnut master key id");
        digest.update(bytes);
        let id = data_encoding::HEXLOWER.encode(&digest.finish().as_ref()[..8]);

        Ok(Self {
            key: LessSafeKey::new(key),
            id,
        })
    }

    /// Write a new random master key to `path`, which must not exist yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists or cannot be written.
    pub fn generate_file(path: &Path) -> Result<Self, KeyError> {
        let mut bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| KeyError::Seal)?;

        let file_error = |source| KeyError::File {
            path: path.display().to_string(),
            source,
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(file_error)?;
        let text = Zeroizing::new(data_encoding::BASE64.encode(bytes.as_ref()) + "\n");
        file.write_all(text.as_bytes()).map_err(file_error)?;
        file.sync_all().map_err(file_error)?;

        Self::from_bytes(&bytes)
    }

    /// Read the master key in `path`, refusing a file which others can read.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, is exposed, or is not a key.
    pub fn from_file(path: &Path) -> Result<Self, KeyError> {
        let shown = || path.display().to_string();
        let file_error = |source| KeyError::File {
            path: shown(),
            source,
        };
        let mut file = std::fs::File::open(path).map_err(file_error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = file.metadata().map_err(file_error)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(KeyError::Exposed(shown()));
            }
        }

        let mut text = Zeroizing::new(String::new());
        file.read_to_string(&mut text).map_err(file_error)?;
        let decoded = Zeroizing::new(
            data_encoding::BASE64
                .decode(text.trim().as_bytes())
                .map_err(|_| KeyError::Format(shown()))?,
        );
        let bytes: Zeroizing<[u8; MASTER_KEY_LEN]> = Zeroizing::new(
            decoded
                .as_slice()
                .try_into()
                .map_err(|_| KeyError::Format(shown()))?,
        );
        Self::from_bytes(&bytes)
    }
}

impl KeyProvider for MasterKey {
    fn seal(&self, context: &[u8], plaintext: &[u8]) -> Result<SealedKey, KeyError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| KeyError::Seal)?;

        let mut buffer = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context),
                &mut buffer,
            )
            .map_err(|_| KeyError::Seal)?;

        Ok(SealedKey {
            kek_id: self.id.clone(),
            nonce: nonce.to_vec(),
            ciphertext: buffer,
        })
    }

    fn unseal(&self, context: &[u8], sealed: &SealedKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if sealed.kek_id != self.id {
            return Err(KeyError::WrongMasterKey {
                needed: sealed.kek_id.clone(),
                held: self.id.clone(),
            });
        }
        let nonce = Nonce::try_assume_unique_for_key(&sealed.nonce).map_err(|_| KeyError::Seal)?;
        let mut buffer = Zeroizing::new(sealed.ciphertext.clone());
        let length = self
            .key
            .open_in_place(nonce, Aad::from(context), buffer.as_mut_slice())
            .map_err(|_| KeyError::Seal)?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }
}

/// Whether a key is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// In the DNSKEY RRset, but not yet signing.
    Published,
    /// In the DNSKEY RRset, and signing.
    Active,
    /// No longer signing. Still published until its deletion time, while its signatures
    /// may be cached.
    Retired,
}

impl KeyState {
    fn code(self) -> u8 {
        match self {
            KeyState::Published => 1,
            KeyState::Active => 2,
            KeyState::Retired => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        [Self::Published, Self::Active, Self::Retired]
            .into_iter()
            .find(|state| state.code() == code)
    }
}

impl fmt::Display for KeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyState::Published => "published",
            KeyState::Active => "active",
            KeyState::Retired => "retired",
        })
    }
}

fn role_code(role: KeyRole) -> u8 {
    match role {
        KeyRole::KeySigning => 1,
        KeyRole::ZoneSigning => 2,
        KeyRole::Combined => 3,
    }
}

fn role_from_code(code: u8) -> Option<KeyRole> {
    [KeyRole::KeySigning, KeyRole::ZoneSigning, KeyRole::Combined]
        .into_iter()
        .find(|&role| role_code(role) == code)
}

/// A signing key as it is stored. The private half stays sealed.
#[derive(Debug, Clone)]
pub struct StoredKey {
    /// The row ID.
    pub id: String,
    /// The zone the key signs.
    pub zone_id: ZoneID,
    /// What the key signs.
    pub role: KeyRole,
    /// The key's algorithm.
    pub algorithm: Algorithm,
    /// The key tag of the DNSKEY record.
    pub key_tag: u16,
    /// The public key.
    pub public_key: Vec<u8>,
    /// Whether the key is in use.
    pub state: KeyState,
    /// When the key was made.
    pub created_at: Timestamp,
    /// When validators can be relied on to have the key. A published key starts signing
    /// then.
    pub activate_at: Option<Timestamp>,
    /// When the key stops, or stopped, signing.
    pub retire_at: Option<Timestamp>,
    /// When the key leaves the DNSKEY RRset.
    pub delete_at: Option<Timestamp>,
    sealed: SealedKey,
}

impl StoredKey {
    /// The public key.
    pub fn public(&self) -> PublicKeyBuf {
        PublicKeyBuf::new(self.public_key.clone(), self.algorithm)
    }

    /// The DNSKEY record data.
    pub fn dnskey(&self) -> DNSKEY {
        self.role.dnskey(&self.public())
    }

    /// Whether the key belongs in the DNSKEY RRset at `now`.
    pub fn is_published(&self, now: Timestamp) -> bool {
        self.delete_at.is_none_or(|delete_at| now < delete_at)
    }

    /// Unseal the key, ready to sign the zone called `origin`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be unsealed, or is not the private half of the
    /// stored public key.
    pub fn signer(
        &self,
        provider: &dyn KeyProvider,
        origin: Name,
        sig_validity: Duration,
    ) -> Result<DnssecSigner, super::SignError> {
        let private = provider.unseal(&context(&self.id, self.zone_id), &self.sealed)?;
        let signer = DnsKey::new(private.as_slice(), self.algorithm)
            .with_role(self.role)
            .with_sig_validity(sig_validity)
            .signer(origin)?;
        if signer.dnskey().public_key().public_bytes() != self.public_key {
            return Err(KeyError::Seal.into());
        }
        Ok(signer)
    }
}

/// What a sealed key is bound to: its own row, in its own zone.
fn context(id: &str, zone_id: ZoneID) -> Vec<u8> {
    format!("{id}/{zone_id}").into_bytes()
}

/// How a zone is signed.
#[derive(Debug, Clone)]
pub struct ZoneSettings {
    /// Whether the zone is signed.
    pub enabled: bool,
    /// NSEC or NSEC3, and the parameters of NSEC3.
    pub nx_proof: NxProofKind,
    /// How long signatures are valid.
    pub sig_validity: Duration,
    /// The zone is signed again when a signature is this close to running out.
    pub resign_before: Duration,
}

impl Default for ZoneSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            nx_proof: NxProofKind::Nsec,
            sig_validity: DEFAULT_SIG_VALIDITY,
            resign_before: DEFAULT_SIG_VALIDITY / 2,
        }
    }
}

/// The keys and settings in a database.
///
/// This borrows a connection, so that its changes can be part of the transaction which
/// also signs the zone.
#[derive(Debug, Clone, Copy)]
pub struct DnsSecKeyStore<'c> {
    connection: &'c Connection,
}

/// A stored value which we do not understand.
fn invalid(column: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(0, column.to_owned(), rusqlite::types::Type::Integer)
}

fn key_from_row(row: &Row<'_>) -> rusqlite::Result<StoredKey> {
    let time = |column: &str| -> rusqlite::Result<Option<Timestamp>> {
        Ok(row
            .get::<_, Option<SqlTimestamp>>(column)?
            .map(Timestamp::from))
    };
    Ok(StoredKey {
        id: row.get("id")?,
        zone_id: row.get("zone_id")?,
        role: role_from_code(row.get("role")?).ok_or_else(|| invalid("role"))?,
        algorithm: Algorithm::from_u8(row.get("algorithm")?),
        key_tag: row.get("key_tag")?,
        public_key: row.get("public_key")?,
        state: KeyState::from_code(row.get("state")?).ok_or_else(|| invalid("state"))?,
        created_at: row.get::<_, SqlTimestamp>("created_at")?.into(),
        activate_at: time("activate_at")?,
        retire_at: time("retire_at")?,
        delete_at: time("delete_at")?,
        sealed: SealedKey {
            kek_id: row.get("kek_id")?,
            nonce: row.get("nonce")?,
            ciphertext: row.get("private_key")?,
        },
    })
}

impl<'c> DnsSecKeyStore<'c> {
    /// The keys and settings reached through `connection`.
    pub fn new(connection: &'c Connection) -> Self {
        Self { connection }
    }

    /// How a zone is signed, or `None` if it never has been.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn settings(&self, zone_id: ZoneID) -> rusqlite::Result<Option<ZoneSettings>> {
        self.connection
            .query_row(
                "SELECT * FROM zone_dnssec WHERE zone_id = :zone_id",
                named_params! { ":zone_id": zone_id },
                |row| {
                    let nx_proof = match row.get::<_, u8>("nx_proof")? {
                        1 => NxProofKind::Nsec,
                        2 => NxProofKind::Nsec3 {
                            algorithm: Nsec3HashAlgorithm::SHA1,
                            salt: row.get::<_, Vec<u8>>("nsec3_salt")?.into(),
                            iterations: row.get("nsec3_iters")?,
                            opt_out: row.get("nsec3_opt_out")?,
                        },
                        _ => return Err(invalid("nx_proof")),
                    };
                    Ok(ZoneSettings {
                        enabled: row.get("enabled")?,
                        nx_proof,
                        sig_validity: Duration::from_secs(
                            row.get::<_, u32>("sig_validity")?.into(),
                        ),
                        resign_before: Duration::from_secs(
                            row.get::<_, u32>("resign_before")?.into(),
                        ),
                    })
                },
            )
            .optional()
    }

    /// Store how a zone is signed.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be written.
    pub fn set_settings(&self, zone_id: ZoneID, settings: &ZoneSettings) -> rusqlite::Result<()> {
        let (nx_proof, salt, iterations, opt_out) = match &settings.nx_proof {
            NxProofKind::Nsec => (1u8, None, None, None),
            NxProofKind::Nsec3 {
                salt,
                iterations,
                opt_out,
                ..
            } => (2, Some(salt.to_vec()), Some(*iterations), Some(*opt_out)),
        };
        let seconds = |duration: Duration| u32::try_from(duration.as_secs()).unwrap_or(u32::MAX);
        self.connection.execute(
            "INSERT OR REPLACE INTO zone_dnssec
                (zone_id, enabled, nx_proof, nsec3_salt, nsec3_iters, nsec3_opt_out,
                 sig_validity, resign_before)
             VALUES (:zone_id, :enabled, :nx_proof, :salt, :iterations, :opt_out,
                 :sig_validity, :resign_before)",
            named_params! {
                ":zone_id": zone_id,
                ":enabled": settings.enabled,
                ":nx_proof": nx_proof,
                ":salt": salt,
                ":iterations": iterations,
                ":opt_out": opt_out,
                ":sig_validity": seconds(settings.sig_validity),
                ":resign_before": seconds(settings.resign_before),
            },
        )?;
        Ok(())
    }

    /// The IDs of the zones which are to be signed.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn enabled_zones(&self) -> rusqlite::Result<Vec<ZoneID>> {
        let mut statement = self
            .connection
            .prepare("SELECT zone_id FROM zone_dnssec WHERE enabled")?;
        statement.query_map([], |row| row.get("zone_id"))?.collect()
    }

    /// The keys of a zone, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn keys(&self, zone_id: ZoneID) -> rusqlite::Result<Vec<StoredKey>> {
        let mut statement = self
            .connection
            .prepare("SELECT * FROM dnssec_key WHERE zone_id = :zone_id ORDER BY rowid")?;
        statement
            .query_map(named_params! { ":zone_id": zone_id }, key_from_row)?
            .collect()
    }

    /// Make a new active key for a zone, and store it sealed.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be generated, sealed or stored.
    pub fn generate(
        &self,
        zone_id: ZoneID,
        role: KeyRole,
        provider: &dyn KeyProvider,
        now: Timestamp,
    ) -> Result<StoredKey, super::SignError> {
        let key = DnsKey::generate(role)?;
        // The signer is only needed for its public half.
        let dnskey = key.signer(Name::root())?.dnskey().clone();
        let public_key = dnskey.public_key().public_bytes().to_vec();
        let id = uuid::Uuid::new_v4().to_string();
        let sealed = provider.seal(&context(&id, zone_id), key.private_der())?;
        let key_tag = dnskey.calculate_key_tag().map_err(DnsSecError::from)?;
        let algorithm = DnsKey::DEFAULT_ALGORITHM;

        self.connection.execute(
            "INSERT INTO dnssec_key
                (id, zone_id, role, algorithm, key_tag, public_key, private_key, nonce,
                 kek_id, state, created_at, activate_at)
             VALUES (:id, :zone_id, :role, :algorithm, :key_tag, :public_key, :private_key,
                 :nonce, :kek_id, :state, :now, :now)",
            named_params! {
                ":id": id,
                ":zone_id": zone_id,
                ":role": role_code(role),
                ":algorithm": u8::from(algorithm),
                ":key_tag": key_tag,
                ":public_key": public_key,
                ":private_key": sealed.ciphertext,
                ":nonce": sealed.nonce,
                ":kek_id": sealed.kek_id,
                ":state": KeyState::Active.code(),
                ":now": SqlTimestamp::from(now),
            },
        )?;

        Ok(StoredKey {
            id,
            zone_id,
            role,
            algorithm,
            key_tag,
            public_key,
            state: KeyState::Active,
            created_at: now,
            activate_at: Some(now),
            retire_at: None,
            delete_at: None,
            sealed,
        })
    }

    /// Store a key's state and times. Nothing else about a key changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be written.
    pub fn update(&self, key: &StoredKey) -> rusqlite::Result<()> {
        self.connection.execute(
            "UPDATE dnssec_key SET state = :state, activate_at = :activate_at,
                retire_at = :retire_at, delete_at = :delete_at
             WHERE id = :id",
            named_params! {
                ":id": key.id,
                ":state": key.state.code(),
                ":activate_at": key.activate_at.map(SqlTimestamp::from),
                ":retire_at": key.retire_at.map(SqlTimestamp::from),
                ":delete_at": key.delete_at.map(SqlTimestamp::from),
            },
        )?;
        Ok(())
    }
}
