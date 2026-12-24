//! The `walnut-server` configuration file.

use std::{
    net::{Ipv4Addr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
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

    /// The address and port for both UDP and TCP, [`default_listen`] if not set.
    /// Not used when systemd passes in sockets.
    pub(crate) listen: Option<SocketAddr>,

    /// How to answer queries of type ANY (RFC 8482).
    #[serde(default)]
    pub(crate) any_policy: AnyPolicy,

    /// How long a TCP or DoT connection may be idle before it is closed, like `"10s"`.
    #[serde(default = "default_idle_timeout", with = "walnut_dns::duration")]
    pub(crate) idle_timeout: Duration,

    /// Where to serve Prometheus metrics. Off if not set; bind it to a private address.
    pub(crate) metrics_address: Option<SocketAddr>,

    /// Resolve names this server is not authoritative for. Off without this table.
    pub(crate) recursion: Option<RecursionSection>,

    /// Serve DNS over TLS (RFC 7858). Off without this table.
    pub(crate) dot: Option<DotSection>,

    /// Serve DNS over plain HTTP, for a reverse proxy which does the TLS.
    /// Off without this table.
    pub(crate) doh: Option<DohSection>,

    /// What clients may use. Nothing is limited unless set.
    #[serde(default)]
    pub(crate) limits: LimitsSection,

    /// Keep signed zones signed. Without this table their signatures run out.
    pub(crate) dnssec: Option<DnssecSection>,
}

/// The `[limits]` table. Each limit is off unless set, but for `pipelined_queries`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct LimitsSection {
    /// TCP, DoT and DoH connections open at once, all together.
    pub(crate) connections: Option<NonZeroUsize>,

    /// Connections open at once from one client. Not applied to trusted proxies.
    pub(crate) connections_per_client: Option<NonZeroUsize>,

    /// Queries one TCP or DoT connection may have waiting for answers before no
    /// more are read from it. 100 if not set.
    pub(crate) pipelined_queries: Option<NonZeroUsize>,

    /// Recursive lookups running at once.
    pub(crate) recursions: Option<NonZeroUsize>,

    /// The sustained rate of queries from one client.
    pub(crate) queries_per_second: Option<NonZeroU32>,

    /// How many queries a client may make at once, before the rate applies.
    /// The same as `queries_per_second` if not set.
    pub(crate) burst: Option<NonZeroU32>,

    /// Clients which the per-client limits do not apply to.
    pub(crate) exempt: Vec<IpNet>,
}

/// The `[doh]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DohSection {
    /// The address and port, [`default_doh_listen`] if not set.
    /// Not used when systemd passes in sockets.
    pub(crate) listen: Option<SocketAddr>,

    /// The path queries are sent to.
    #[serde(default = "default_doh_path")]
    pub(crate) path: String,

    /// Proxies whose `X-Forwarded-For` says who the client is. Without one, no
    /// client of a TCP listener may recurse. Whoever can open a Unix socket is
    /// trusted as a proxy already.
    #[serde(default)]
    pub(crate) trusted_proxies: Vec<IpNet>,
}

/// The `[dot]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DotSection {
    /// The address and port, [`default_dot_listen`] if not set.
    /// Not used when systemd passes in sockets.
    pub(crate) listen: Option<SocketAddr>,

    /// PEM file holding the certificate chain, the server's own certificate first.
    pub(crate) certificate: PathBuf,

    /// PEM file holding the private key of the certificate.
    pub(crate) key: PathBuf,
}

/// The `[dnssec]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnssecSection {
    /// The master key which encrypts the signing keys in the database.
    #[cfg_attr(
        not(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs")),
        allow(dead_code)
    )]
    pub(crate) master_key_file: PathBuf,

    /// How often to look for zones which are due to be signed, like `"5m"`. At most an
    /// hour.
    #[serde(default = "default_interval", with = "walnut_dns::duration")]
    #[cfg_attr(
        not(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs")),
        allow(dead_code)
    )]
    pub(crate) interval: Duration,
}

fn default_interval() -> Duration {
    Duration::from_secs(60)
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
    #[serde(default, with = "walnut_dns::duration::option")]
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

pub(crate) fn default_listen() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 8053).into()
}

fn default_idle_timeout() -> Duration {
    Duration::from_secs(10)
}

pub(crate) fn default_dot_listen() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 8853).into()
}

pub(crate) fn default_doh_listen() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 8453).into()
}

fn default_doh_path() -> String {
    "/dns-query".into()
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
        if config.idle_timeout.is_zero() {
            return Err(serde::de::Error::custom("idle_timeout must not be zero"));
        }
        // Joining leaves an absolute path as it is.
        config.database = directory.join(&config.database);
        if let Some(cache) = config.recursion.as_mut().and_then(|r| r.cache.as_mut()) {
            *cache = directory.join(&cache);
        }
        if config
            .doh
            .as_ref()
            .is_some_and(|doh| !doh.path.starts_with('/'))
        {
            return Err(serde::de::Error::custom("the doh path must start with `/`"));
        }
        if config.limits.burst.is_some() && config.limits.queries_per_second.is_none() {
            return Err(serde::de::Error::custom("burst needs queries_per_second"));
        }
        if let Some(dot) = config.dot.as_mut() {
            dot.certificate = directory.join(&dot.certificate);
            dot.key = directory.join(&dot.key);
        }
        if let Some(dnssec) = config.dnssec.as_mut() {
            dnssec.master_key_file = directory.join(&dnssec.master_key_file);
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
        assert!(config.listen.is_none());
        assert_eq!(config.any_policy, AnyPolicy::Full);
        assert!(config.metrics_address.is_none());
        assert_eq!(config.idle_timeout, Duration::from_secs(10));
        assert!(config.recursion.is_none());
        assert!(config.dot.is_none());
        assert!(config.doh.is_none());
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
            idle_timeout = "30s"
            metrics_address = "127.0.0.1:9153"

            [recursion]
            allow = ["192.168.0.0/16"]
            allow_unknown_peer = true
            timeout = "3s"
            cache = "cache.db"

            [dot]
            listen = "[::]:853"
            certificate = "fullchain.pem"
            key = "/etc/keys/dns.pem"
            "#,
        )
        .unwrap();
        assert_eq!(config.database, Path::new("/var/lib/walnut/zones.db"));
        assert_eq!(config.listen, "[::]:53".parse().ok());
        assert_eq!(config.any_policy, AnyPolicy::NotImp);
        assert_eq!(config.idle_timeout, Duration::from_secs(30));
        assert_eq!(config.metrics_address, "127.0.0.1:9153".parse().ok());

        let dot = config.dot.unwrap();
        assert_eq!(dot.listen, "[::]:853".parse().ok());
        assert_eq!(dot.certificate, Path::new("/etc/walnut/fullchain.pem"));
        assert_eq!(dot.key, Path::new("/etc/keys/dns.pem"));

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
    fn dnssec_table_takes_a_default_interval() {
        let config =
            parse("database = \"zones.db\"\n[dnssec]\nmaster_key_file = \"master.key\"").unwrap();
        let dnssec = config.dnssec.unwrap();
        assert_eq!(dnssec.master_key_file, Path::new("/etc/walnut/master.key"));
        assert_eq!(dnssec.interval, default_interval());
        assert!(parse("database = \"a\"\n[dnssec]").is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(parse("database = \"a\"\nport = 53").is_err());
        assert!(parse("database = \"a\"\n[recursion]\nalow = []").is_err());
    }

    #[test]
    fn doh_configuration() {
        let config = parse("database = \"a\"\n[doh]").unwrap();
        let doh = config.doh.unwrap();
        assert_eq!(doh.path, "/dns-query");
        assert!(doh.listen.is_none() && doh.trusted_proxies.is_empty());
        assert!(parse("database = \"a\"\n[doh]\npath = \"q\"").is_err());
    }

    #[test]
    fn limits_configuration() {
        let config =
            parse("database = \"a\"\n[limits]\nrecursions = 5\nburst = 2\nqueries_per_second = 1")
                .unwrap();
        assert_eq!(config.limits.recursions, NonZeroUsize::new(5));
        assert!(config.limits.connections.is_none());
        assert!(config.limits.pipelined_queries.is_none());
        assert!(parse("database = \"a\"\n[limits]\npipelined_queries = 0").is_err());
        assert!(parse("database = \"a\"\n[limits]\nburst = 2").is_err());
        assert!(parse("database = \"a\"\n[limits]\nconnections = 0").is_err());
    }

    #[test]
    fn zero_idle_timeout_is_rejected() {
        assert!(parse("database = \"a\"\nidle_timeout = \"0s\"").is_err());
    }

    #[test]
    fn examples_parse() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/server");
        for name in ["authoritative", "recursive", "recursion-denied"] {
            Config::load(&directory.join(format!("{name}.toml"))).unwrap();
        }
        Config::load(&directory.join("../systemd/server.toml")).unwrap();
    }
}
