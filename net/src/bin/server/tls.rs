//! TLS settings for DNS over TLS (RFC 7858).

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use parking_lot::RwLock;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use walnut_dns::tls::default_provider;

type Error = Box<dyn std::error::Error>;

/// The certificate and key in use, which can be read again from their files.
#[derive(Debug)]
pub(crate) struct Certificate {
    certificate: PathBuf,
    key: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
}

impl Certificate {
    /// Load the certificate chain and private key from their PEM files.
    pub(crate) fn load(certificate: &Path, key: &Path) -> Result<Arc<Self>, Error> {
        Ok(Arc::new(Self {
            current: RwLock::new(read(certificate, key)?),
            certificate: certificate.to_owned(),
            key: key.to_owned(),
        }))
    }

    /// Read the files again. New connections use what they hold now. On an error,
    /// the certificate in use is kept.
    pub(crate) fn reload(&self) -> Result<(), Error> {
        let next = read(&self.certificate, &self.key)?;
        *self.current.write() = next;
        Ok(())
    }
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().clone())
    }
}

fn read(certificate: &Path, key: &Path) -> Result<Arc<CertifiedKey>, Error> {
    let failed = |path: &Path, error: &dyn std::fmt::Display| {
        format!("could not read {}: {error}", path.display())
    };

    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| failed(certificate, &error))?;
    if chain.is_empty() {
        return Err(failed(certificate, &"no certificate in the file").into());
    }
    let private_key = PrivateKeyDer::from_pem_file(key).map_err(|error| failed(key, &error))?;

    // Checks that the key belongs to the certificate.
    let certified = CertifiedKey::from_der(chain, private_key, &default_provider())
        .map_err(|error| failed(key, &error))?;
    Ok(Arc::new(certified))
}

/// A TLS configuration which presents `certificate`, whatever it holds at the time.
pub(crate) fn server_config(certificate: Arc<Certificate>) -> Result<ServerConfig, Error> {
    let mut config = ServerConfig::builder_with_provider(default_provider().into())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certificate);
    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(config)
}
