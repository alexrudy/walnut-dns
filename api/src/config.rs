use std::{net::Ipv4Addr, path::PathBuf};

use config::ConfigError;
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub db: DatabaseConfig,
    pub server: ServerConfig,
    pub cache: CacheConfig,
    pub dnssec: Option<DnssecConfig>,
}

impl Config {
    /// Load configuration from a file
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        let settings = config::Config::builder()
            .add_source(config::File::from(path))
            .add_source(config::Environment::with_prefix("WALNUT"))
            .build()?;

        settings.try_deserialize()
    }
}

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    pub path: String,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self { path: "".into() }
    }
}

/// The recursive caches of a `walnut-server` on this host.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    /// The file set as `recursion.cache` for the server
    pub path: Option<String>,
}

/// How to sign zones which have DNSSEC enabled when they are edited.
#[derive(Debug, Deserialize)]
pub struct DnssecConfig {
    /// The file set as `dnssec.master_key_file` for the server
    pub master_key_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Host to bind to
    pub host: String,

    /// Port to bind to
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port: 8080,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(toml: &str) -> (String, u16) {
        let config: Config = config::Config::builder()
            .add_source(config::File::from_str(toml, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        (config.server.host, config.server.port)
    }

    #[test]
    fn server_settings_default_individually() {
        let local = "127.0.0.1".to_string();
        assert_eq!(server(""), (local.clone(), 8080));
        assert_eq!(server("[server]"), (local.clone(), 8080));
        assert_eq!(server("[server]\nport = 9000"), (local, 9000));
        assert_eq!(
            server("[server]\nhost = \"::1\""),
            ("::1".to_string(), 8080)
        );
    }
}
