//! Keeping signed zones signed: a schedule which signs them again before their signatures
//! run out, or when their keys change.

use std::{path::Path, sync::Arc, time::Duration};

use metrics::{counter, gauge};
use tokio::task::JoinHandle;
use walnut_dns::{
    database::{MasterKey, ZoneSigner},
    telemetry,
};

/// How long to wait for another writer before giving up until the next check.
const BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// The running schedule. It stops when this is dropped.
pub(crate) struct Schedule(JoinHandle<()>);

impl Drop for Schedule {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The schedule's own connection, so that signing does not hold up queries.
struct Resigner {
    signer: ZoneSigner,
    connection: rusqlite::Connection,
}

impl Resigner {
    /// Check every signed zone, and sign those which are due.
    fn run(&mut self) {
        let checks = match self
            .signer
            .resign_due(&mut self.connection, jiff::Timestamp::now())
        {
            Ok(checks) => checks,
            Err(error) => {
                counter!(telemetry::DNSSEC_SIGNINGS, "zone" => "", "result" => "error")
                    .increment(1);
                tracing::error!(%error, "could not check the signed zones");
                return;
            }
        };

        for check in checks {
            let check = match check {
                Ok(check) => check,
                Err(error) => {
                    counter!(telemetry::DNSSEC_SIGNINGS, "zone" => "", "result" => "error")
                        .increment(1);
                    tracing::error!(%error, "could not check a signed zone");
                    continue;
                }
            };
            let zone = check.zone.to_string();
            if let Some(expires) = check.expires {
                gauge!(telemetry::DNSSEC_SIGNATURE_EXPIRY, "zone" => zone.clone())
                    .set(expires.as_second() as f64);
            }
            match check.signed {
                Ok(false) => {}
                Ok(true) => {
                    counter!(telemetry::DNSSEC_SIGNINGS, "zone" => zone, "result" => "ok")
                        .increment(1);
                    tracing::info!(zone = %check.zone, expires = ?check.expires, "signed again");
                }
                Err(error) => {
                    counter!(telemetry::DNSSEC_SIGNINGS, "zone" => zone, "result" => "error")
                        .increment(1);
                    tracing::error!(
                        zone = %check.zone,
                        expires = ?check.expires,
                        %error,
                        "could not sign the zone: it will fail validation once its signatures expire"
                    );
                }
            }
        }
    }
}

/// Sign whatever is already due, then keep checking every `interval`.
pub(crate) async fn start(
    database: &Path,
    master_key_file: &Path,
    interval: Duration,
) -> Result<Schedule, Box<dyn std::error::Error>> {
    let signer = ZoneSigner::new(Arc::new(MasterKey::from_file(master_key_file)?));
    let connection = rusqlite::Connection::open(database)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    let mut resigner = Resigner { signer, connection };

    // Before serving, so that a server which was stopped for a while comes back valid.
    resigner = tokio::task::spawn_blocking(move || {
        resigner.run();
        resigner
    })
    .await?;

    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let run = tokio::task::spawn_blocking(move || {
                resigner.run();
                resigner
            });
            resigner = match run.await {
                Ok(resigner) => resigner,
                Err(error) => {
                    tracing::error!(%error, "the signing schedule stopped");
                    return;
                }
            };
        }
    });
    Ok(Schedule(task))
}
