//! The `walnut-server` configuration file.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use ipnet::IpNet;
use serde::Deserialize;
use walnut_dns::{authority::AnyPolicy, server::recursion::RecursionConfig};

/// Everything the server can be told. Unknown keys are errors, so a typo is not ignored.
///
/// Relative paths are relative to the directory holding the configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// The SQLite database holding the zones.
    pub(crate) database: PathBuf,

    /// The address and port for both UDP and TCP.
    #[serde(default = "default_listen")]
    pub(crate) listen: SocketAddr,

    /// How to answer queries of type ANY (RFC 8482).
    #[serde(default)]
    pub(crate) any_policy: AnyPolicy,

    /// Where to serve Prometheus metrics. Off if not set; bind it to a private address.
    pub(crate) metrics_address: Option<SocketAddr>,

    /// Resolve names this server is not authoritative for. Off without this table.
    pub(crate) recursion: Option<RecursionSection>,
}

/// The `[recursion]` table. What is left out takes the [`RecursionConfig`] default.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecursionSection {
    /// Networks whose clients may recurse. Replaces the default, which is loopback only.
    allow: Option<Vec<IpNet>>,

    /// Whether a client whose address is not known may recurse.
    allow_unknown_peer: Option<bool>,

    /// The longest a single resolution may take, like `"10s"`.
    #[serde(default, with = "humantime_serde")]
    timeout: Option<Duration>,

    /// The SQLite file for the recursive caches. In memory if not set.
    pub(crate) cache: Option<PathBuf>,
}

impl RecursionSection {
    /// Who may recurse, and for how long.
    pub(crate) fn policy(&self) -> RecursionConfig {
        let mut policy = RecursionConfig::default();
        if let Some(allow) = &self.allow {
            policy.allow = allow.clone();
        }
        if let Some(allow_unknown_peer) = self.allow_unknown_peer {
            policy.allow_unknown_peer = allow_unknown_peer;
        }
        if let Some(timeout) = self.timeout {
            policy.timeout = timeout;
        }
        policy
    }
}

fn default_listen() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 8053).into()
}

impl Config {
    /// Read the configuration file at `path`.
    pub(crate) fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("could not read configuration {}: {error}", path.display()))?;
        let directory = path.parent().unwrap_or(Path::new(""));
        Self::parse(&text, directory)
            .map_err(|error| format!("invalid configuration {}: {error}", path.display()).into())
    }

    fn parse(text: &str, directory: &Path) -> Result<Self, toml_edit::de::Error> {
        let mut config: Self = toml_edit::de::from_str(text)?;
        // Joining leaves an absolute path as it is.
        config.database = directory.join(&config.database);
        if let Some(cache) = config.recursion.as_mut().and_then(|r| r.cache.as_mut()) {
            *cache = directory.join(&cache);
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, toml_edit::de::Error> {
        Config::parse(text, Path::new("/etc/walnut"))
    }

    #[test]
    fn minimal_configuration_takes_defaults() {
        let config = parse(r#"database = "zones.db""#).unwrap();
        assert_eq!(config.database, Path::new("/etc/walnut/zones.db"));
        assert_eq!(config.listen, default_listen());
        assert_eq!(config.any_policy, AnyPolicy::Full);
        assert!(config.metrics_address.is_none());
        assert!(config.recursion.is_none());
    }

    #[test]
    fn empty_recursion_table_enables_recursion_for_loopback() {
        let config = parse("database = \"zones.db\"\n[recursion]").unwrap();
        let section = config.recursion.unwrap();
        assert!(section.cache.is_none());
        assert_eq!(section.policy().allow, RecursionConfig::default().allow);
    }

    #[test]
    fn full_configuration() {
        let config = parse(
            r#"
            database = "/var/lib/walnut/zones.db"
            listen = "[::]:53"
            any_policy = "notimp"
            metrics_address = "127.0.0.1:9153"

            [recursion]
            allow = ["192.168.0.0/16"]
            allow_unknown_peer = true
            timeout = "3s"
            cache = "cache.db"
            "#,
        )
        .unwrap();
        assert_eq!(config.database, Path::new("/var/lib/walnut/zones.db"));
        assert_eq!(config.listen, "[::]:53".parse().unwrap());
        assert_eq!(config.any_policy, AnyPolicy::NotImp);
        assert_eq!(config.metrics_address, "127.0.0.1:9153".parse().ok());

        let section = config.recursion.unwrap();
        assert_eq!(
            section.cache.as_deref(),
            Some(Path::new("/etc/walnut/cache.db"))
        );
        let policy = section.policy();
        assert_eq!(policy.allow, ["192.168.0.0/16".parse::<IpNet>().unwrap()]);
        assert!(policy.allow_unknown_peer);
        assert_eq!(policy.timeout, Duration::from_secs(3));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(parse("database = \"a\"\nport = 53").is_err());
        assert!(parse("database = \"a\"\n[recursion]\nalow = []").is_err());
    }

    #[test]
    fn examples_parse() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/server");
        for name in ["authoritative", "recursive", "recursion-denied"] {
            Config::load(&directory.join(format!("{name}.toml"))).unwrap();
        }
    }
}
