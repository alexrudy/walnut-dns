//! Keeping DNSSEC zones signed as they are edited.

use rusqlite::Connection;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
use walnut_dns::database::{SignError, ZoneSigner};
use walnut_dns::{ZoneInfo as _, database::ZonePersistence};
use walnut_proto::rr::{Name, RecordType, Zone, ZoneID, ZoneType};

use crate::{
    config::DnssecConfig,
    records::{Rejection, conflict},
};

/// Signs zones after an edit, if the API was given the master key.
#[derive(Debug, Clone, Default)]
pub(crate) struct Signing {
    #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
    pub(crate) signer: Option<ZoneSigner>,
}

impl Signing {
    /// Read the master key, if one is configured.
    pub(crate) fn new(config: Option<&DnssecConfig>) -> Result<Self, Box<dyn std::error::Error>> {
        let Some(config) = config else {
            return Ok(Self::default());
        };

        #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
        {
            let key = walnut_dns::database::MasterKey::from_file(&config.master_key_file)?;
            Ok(Self {
                signer: Some(ZoneSigner::new(std::sync::Arc::new(key))),
            })
        }
        #[cfg(not(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs")))]
        Err(format!(
            "`dnssec.master_key_file` is {}, but walnut-api was built without DNSSEC support",
            config.master_key_file.display()
        )
        .into())
    }

    /// Sign a zone whose stored records have changed. Does nothing if DNSSEC is not
    /// enabled for it.
    ///
    /// Call this in the transaction which changed the records, and roll that back on any
    /// error or rejection: the stored signatures no longer match the records.
    pub(crate) fn sign(
        &self,
        connection: &Connection,
        id: ZoneID,
    ) -> rusqlite::Result<Result<(), Rejection>> {
        if !ZonePersistence::new(connection).is_signed_here(id)? {
            return Ok(Ok(()));
        }

        #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
        if let Some(signer) = &self.signer {
            return match signer.sign_edited(connection, id, jiff::Timestamp::now()) {
                Ok(_) => Ok(Ok(())),
                Err(SignError::Database(error)) => Err(error),
                Err(SignError::Refused(why)) => Ok(Err(conflict(why))),
                Err(error) => {
                    tracing::error!(%error, zone = %id, "unable to sign a zone");
                    Ok(Err((
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        format!("The zone couldn't be signed, so nothing was changed: {error}"),
                    )))
                }
            };
        }

        Ok(Err(conflict(
            "This zone is signed with DNSSEC, and walnut-api can't sign it. \
             Set `dnssec.master_key_file` to walnut-server's master key",
        )))
    }
}

/// Refuse to change a signed zone's settings in a way which would stop it being signed.
///
/// The other settings aren't covered by signatures, so changing them needs no signing.
pub(crate) fn check_settings(
    connection: &Connection,
    zone: &Zone,
) -> rusqlite::Result<Result<(), Rejection>> {
    let zones = ZonePersistence::new(connection);
    if !zones.is_signed_here(zone.id())? {
        return Ok(Ok(()));
    }
    let stored = zones.get(zone.id())?;
    if zone.zone_type() != ZoneType::Primary
        || zone.name() != stored.name()
        || zone.dns_class() != stored.dns_class()
    {
        return Ok(Err(conflict(
            "This zone is signed with DNSSEC, so it must stay a primary zone with the same \
             name and class. Disable DNSSEC first",
        )));
    }
    Ok(Ok(()))
}

/// Whether signing the zone at `origin` makes, and so replaces, these records.
pub(crate) fn is_generated(origin: &Name, name: &Name, record_type: RecordType) -> bool {
    match record_type {
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM => true,
        RecordType::DNSKEY => name == origin,
        _ => false,
    }
}
