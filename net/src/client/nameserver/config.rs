//! Configuration for a [`Nameserver`](super::Nameserver): which transports to
//! use at an address, and how to choose between them.

use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;

use crate::client::endpoint::{Endpoint, Transport};

#[cfg(feature = "tls")]
use crate::client::endpoint::TlsAuth;

/// Policy that controls how a nameserver selects a transport.
///
/// The policy decides which transports are *allowed* and in what order they
/// are *preferred*. Within the preference order, healthier and faster
/// transports are tried first, and transports which have been failing are
/// tried last. A request falls through to the next allowed transport on
/// transport failure, or when a UDP response is truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPolicy {
    /// Prefer unencrypted transports (UDP, then TCP), falling back to encrypted ones.
    PlainFirst,

    /// Prefer encrypted transports, falling back to plain ones.
    #[default]
    EncryptedFirst,

    /// Only use encrypted transports; never downgrade.
    EncryptedOnly,

    /// Only use stream transports (TCP, TLS, HTTPS): no UDP.
    StreamOnly,
}

impl TransportPolicy {
    /// Is `transport` allowed at all under this policy?
    pub fn allows(&self, transport: &Transport) -> bool {
        match self {
            TransportPolicy::PlainFirst | TransportPolicy::EncryptedFirst => true,
            TransportPolicy::EncryptedOnly => transport.is_encrypted(),
            TransportPolicy::StreamOnly => !matches!(transport, Transport::Udp),
        }
    }

    /// Preference class of `transport`; lower is tried first.
    pub(super) fn class(&self, transport: &Transport) -> u8 {
        match self {
            TransportPolicy::EncryptedFirst => u8::from(!transport.is_encrypted()),
            TransportPolicy::PlainFirst => u8::from(transport.is_encrypted()),
            TransportPolicy::EncryptedOnly | TransportPolicy::StreamOnly => 0,
        }
    }
}

/// A restriction on the transports used for one request, in addition to the
/// nameserver's own [`TransportPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportFilter {
    /// Any transport the policy allows.
    #[default]
    Any,

    /// Only stream transports (TCP, TLS, HTTPS). Responses over a stream are
    /// not open to the off-path spoofing which UDP is.
    StreamOnly,
}

impl TransportFilter {
    pub fn allows(&self, transport: &Transport) -> bool {
        match self {
            TransportFilter::Any => true,
            TransportFilter::StreamOnly => !matches!(transport, Transport::Udp),
        }
    }
}

/// How a nameserver reacts to a transport failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct HealthConfig {
    /// How long a transport which failed stays at the bottom of the order,
    /// before it is given another chance.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub failure_backoff: Duration,

    /// How long to wait for a response over one transport, covering connecting
    /// and handshaking as well as the response. A transport which times out is
    /// treated as failed, and the nameserver moves on to its next one.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub request_timeout: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            failure_backoff: Duration::from_secs(30),
            request_timeout: Duration::from_secs(2),
        }
    }
}

impl HealthConfig {
    pub fn with_failure_backoff(mut self, backoff: Duration) -> Self {
        self.failure_backoff = backoff;
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

/// One transport to use at a nameserver's address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TransportConfig {
    pub transport: Transport,

    /// Port override. Defaults to the transport's conventional port.
    #[serde(default)]
    pub port: Option<u16>,
}

impl TransportConfig {
    pub fn new(transport: Transport) -> Self {
        Self {
            transport,
            port: None,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn udp() -> Self {
        Self::new(Transport::Udp)
    }

    pub fn tcp() -> Self {
        Self::new(Transport::Tcp)
    }

    /// DNS over TLS, verifying the server certificate against `server_name`.
    #[cfg(feature = "tls")]
    pub fn tls(server_name: impl Into<Box<str>>) -> Self {
        Self::new(Transport::Tls {
            auth: TlsAuth::Verify(server_name.into()),
        })
    }

    /// DNS over HTTPS, verifying the server certificate against `server_name`.
    #[cfg(all(feature = "h2", feature = "tls"))]
    pub fn https(server_name: impl Into<Box<str>>, path: impl Into<Box<str>>) -> Self {
        Self::new(Transport::Https {
            auth: TlsAuth::Verify(server_name.into()),
            path: path.into(),
        })
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.transport.default_port())
    }

    pub fn endpoint(&self, address: IpAddr) -> Endpoint {
        Endpoint::new((address, self.port()).into(), self.transport.clone())
    }
}

/// A nameserver at one IP address, reachable over one or more transports.
///
/// In configuration a nameserver can be written in three ways:
///
/// ```toml
/// # A bare address: UDP, with TCP when a reply is truncated or UDP fails.
/// nameserver = ["9.9.9.9"]
///
/// # With the name on its certificate: the same, plus verified DNS over TLS
/// # (and DNS over HTTPS at `/dns-query`, when built with it). Encrypted
/// # transports are preferred, and plain ones are the fallback.
/// [[nameserver]]
/// address = "1.1.1.1"
/// name = "cloudflare-dns.com"
///
/// # One transport, written as a URL: SCHEME://[NAME@]ADDRESS[:PORT][/PATH]
/// nameserver = [
///     "udp://9.9.9.9",
///     "tls://dns.google@8.8.8.8",
///     "https://dns.google@[2001:4860:4860::8888]:443/dns-query",
/// ]
///
/// # Every transport spelled out, for the odd cases.
/// [[nameserver]]
/// address = "192.0.2.1"
/// transports = [{ transport = "tcp", port = 5353 }]
/// ```
///
/// `policy` and `health` may be given to either table form. `name` and
/// `transports` are alternatives: giving both is an error.
#[derive(Debug, Clone)]
pub struct NameserverConfig {
    pub address: IpAddr,
    pub transports: Vec<TransportConfig>,
    pub policy: TransportPolicy,
    pub health: HealthConfig,
}

/// The table form of a [`NameserverConfig`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameserverTable {
    address: IpAddr,
    name: Option<String>,
    transports: Option<Vec<TransportConfig>>,
    policy: Option<TransportPolicy>,
    #[serde(default)]
    health: HealthConfig,
}

impl NameserverTable {
    fn build(self) -> Result<NameserverConfig, String> {
        let NameserverTable {
            address,
            name,
            transports,
            policy,
            health,
        } = self;

        let config = match (name, transports) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "nameserver {address}: give a `name` or `transports`, not both"
                ));
            }
            (Some(name), None) => NameserverConfig::verified(address, &name)
                .map_err(|error| format!("nameserver {address}: {error}"))?,
            (None, Some(transports)) if transports.is_empty() => {
                return Err(format!("nameserver {address}: `transports` is empty"));
            }
            (None, Some(transports)) => {
                NameserverConfig::new(address, transports, TransportPolicy::default())
            }
            (None, None) => NameserverConfig::plain(address),
        };

        Ok(NameserverConfig {
            policy: policy.unwrap_or(config.policy),
            health,
            ..config
        })
    }
}

impl<'de> Deserialize<'de> for NameserverConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, Visitor};

        struct NameserverVisitor;

        impl<'de> Visitor<'de> for NameserverVisitor {
            type Value = NameserverConfig;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an IP address, a nameserver URL, or a table with an `address`")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse().map_err(E::custom)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                NameserverTable::deserialize(de::value::MapAccessDeserializer::new(map))?
                    .build()
                    .map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(NameserverVisitor)
    }
}

/// Parse a nameserver from a string:
///
/// - `1.1.1.1`, or `1.1.1.1:5353`: UDP and TCP, on the standard port or the one given.
/// - `udp://ADDRESS[:PORT]` and `tcp://ADDRESS[:PORT]`: that transport alone.
/// - `tls://NAME@ADDRESS[:PORT]`: DNS over TLS, verifying the certificate against `NAME`.
///   The port defaults to 853.
/// - `https://NAME@ADDRESS[:PORT][/PATH]`: DNS over HTTPS, verifying against `NAME`. The port
///   defaults to 443, and the path to `/dns-query`.
///
/// An IPv6 address with a port is written in brackets: `[2001:db8::1]:5353`.
impl std::str::FromStr for NameserverConfig {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some((scheme, rest)) = value.split_once("://") else {
            let (address, port) = parse_host(value)?;
            return Ok(match port {
                None => Self::plain(address),
                Some(port) => Self::new(
                    address,
                    vec![
                        TransportConfig::udp().with_port(port),
                        TransportConfig::tcp().with_port(port),
                    ],
                    TransportPolicy::PlainFirst,
                ),
            });
        };

        let (authority, path) = match rest.find('/') {
            Some(slash) => rest.split_at(slash),
            None => (rest, ""),
        };
        let (name, host) = match authority.split_once('@') {
            Some((name, host)) => (Some(name), host),
            None => (None, authority),
        };
        let (address, port) = parse_host(host)?;

        let transport = match (scheme, name) {
            ("udp", None) | ("tcp", None) if !path.is_empty() => {
                return Err(format!("`{value}`: {scheme}:// takes no path"));
            }
            ("udp", None) => TransportConfig::udp(),
            ("tcp", None) => TransportConfig::tcp(),
            ("udp" | "tcp", Some(_)) => {
                return Err(format!(
                    "`{value}`: {scheme}:// is not encrypted, so it has no server name to verify"
                ));
            }
            ("tls" | "https", None) => {
                return Err(format!(
                    "`{value}`: {scheme}:// needs the server name, as {scheme}://NAME@{host}"
                ));
            }
            ("tls", Some(name)) => encrypted(name, None, path)?,
            ("https", Some(name)) => encrypted(name, Some(path), path)?,
            _ => {
                return Err(format!(
                    "`{value}`: unknown scheme `{scheme}`, expected udp, tcp, tls or https"
                ));
            }
        };

        let transport = match port {
            Some(port) => transport.with_port(port),
            None => transport,
        };
        Ok(Self::single(address, transport))
    }
}

/// An address with an optional port: `192.0.2.1`, `192.0.2.1:53`, `2001:db8::1`, `[2001:db8::1]`
/// or `[2001:db8::1]:53`.
fn parse_host(host: &str) -> Result<(IpAddr, Option<u16>), String> {
    if let Ok(socket) = host.parse::<std::net::SocketAddr>() {
        return Ok((socket.ip(), Some(socket.port())));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().map(|address| (address, None)).map_err(|_| {
        format!(
            "`{host}` is not an IP address (or a udp://, tcp://, tls:// or https:// nameserver URL)"
        )
    })
}

/// A verified TLS transport (or HTTPS, if `https_path` is given) for the server `name`.
#[allow(unused_variables)]
fn encrypted(name: &str, https_path: Option<&str>, path: &str) -> Result<TransportConfig, String> {
    #[cfg(feature = "tls")]
    {
        rustls::pki_types::ServerName::try_from(name)
            .map_err(|_| format!("`{name}` is not a valid server name"))?;
        match https_path {
            None if !path.is_empty() => Err("tls:// takes no path".to_string()),
            None => Ok(TransportConfig::tls(name)),
            #[cfg(feature = "h2")]
            Some(path) => {
                let path = if path.is_empty() || path == "/" {
                    "/dns-query"
                } else {
                    path
                };
                Ok(TransportConfig::https(name, path))
            }
            #[cfg(not(feature = "h2"))]
            Some(_) => Err("https:// needs a build with the `h2` feature".to_string()),
        }
    }
    #[cfg(not(feature = "tls"))]
    {
        Err("tls:// and https:// need a build with the `tls` feature".to_string())
    }
}

impl NameserverConfig {
    pub fn new(address: IpAddr, transports: Vec<TransportConfig>, policy: TransportPolicy) -> Self {
        Self {
            address,
            transports,
            policy,
            health: HealthConfig::default(),
        }
    }

    pub fn with_health(mut self, health: HealthConfig) -> Self {
        self.health = health;
        self
    }

    /// UDP, then TCP, on the standard ports. The form a bare address in configuration takes.
    pub fn plain(address: IpAddr) -> Self {
        Self::new(
            address,
            vec![TransportConfig::udp(), TransportConfig::tcp()],
            TransportPolicy::PlainFirst,
        )
    }

    /// A server whose certificate is for `name`: UDP and TCP, plus verified DNS over TLS and,
    /// when built with it, DNS over HTTPS at `/dns-query`. Encrypted transports are preferred,
    /// and plain ones are the fallback.
    ///
    /// # Errors
    /// If `name` is not a valid server name, or this build has no encrypted transports to use it
    /// for (it would be silently ignored).
    pub fn verified(address: IpAddr, name: &str) -> Result<Self, String> {
        #[cfg(feature = "tls")]
        {
            rustls::pki_types::ServerName::try_from(name)
                .map_err(|_| format!("`{name}` is not a valid server name"))?;

            let mut transports = vec![TransportConfig::udp(), TransportConfig::tcp()];
            transports.push(TransportConfig::tls(name));
            #[cfg(feature = "h2")]
            transports.push(TransportConfig::https(name, "/dns-query"));
            Ok(Self::new(
                address,
                transports,
                TransportPolicy::EncryptedFirst,
            ))
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (address, name);
            Err("`name` needs a build with the `tls` feature".to_string())
        }
    }

    pub fn single(address: IpAddr, transport: TransportConfig) -> Self {
        Self::new(address, vec![transport], TransportPolicy::default())
    }

    pub fn endpoints(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.transports.iter().map(|t| t.endpoint(self.address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_is_optional_and_configurable_in_toml() {
        let plain: NameserverConfig = toml_edit::de::from_str(
            r#"address = "1.1.1.1"
transports = [{ transport = "udp" }]"#,
        )
        .unwrap();
        assert_eq!(plain.health, HealthConfig::default());

        let tuned: NameserverConfig = toml_edit::de::from_str(
            r#"address = "1.1.1.1"
transports = [{ transport = "udp" }]
health = { failure_backoff = "5s", request_timeout = "750ms" }"#,
        )
        .unwrap();
        assert_eq!(tuned.health.failure_backoff, Duration::from_secs(5));
        assert_eq!(tuned.health.request_timeout, Duration::from_millis(750));
        assert_eq!(
            HealthConfig::default().request_timeout,
            Duration::from_secs(2)
        );

        let compound: HealthConfig =
            toml_edit::de::from_str(r#"failure_backoff = "1m 30s""#).unwrap();
        assert_eq!(compound.failure_backoff, Duration::from_secs(90));

        let bad = toml_edit::de::from_str::<HealthConfig>(r#"failure_backoff = "soon""#);
        assert!(bad.is_err());
    }

    fn parse(toml: &str) -> Result<Vec<NameserverConfig>, String> {
        #[derive(Deserialize)]
        struct Config {
            nameserver: Vec<NameserverConfig>,
        }
        toml_edit::de::from_str::<Config>(toml)
            .map(|config| config.nameserver)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_bare_address_is_plain_udp_and_tcp() {
        let servers = parse(r#"nameserver = ["1.1.1.1", "2606:4700:4700::1111"]"#).unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].address, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            servers[0].transports,
            vec![TransportConfig::udp(), TransportConfig::tcp()]
        );
        assert_eq!(servers[0].policy, TransportPolicy::PlainFirst);
        assert!(servers[1].address.is_ipv6());
    }

    #[test]
    fn strings_and_tables_mix() {
        let servers = parse(
            r#"nameserver = [
                "9.9.9.9",
                { address = "8.8.8.8", transports = [{ transport = "tcp", port = 5353 }] },
            ]"#,
        )
        .unwrap();
        assert_eq!(
            servers[1].transports,
            vec![TransportConfig::tcp().with_port(5353)]
        );
    }

    #[test]
    fn a_table_with_only_an_address_is_plain() {
        let servers = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
health = { failure_backoff = "5s" }"#,
        )
        .unwrap();
        assert_eq!(servers[0].transports.len(), 2);
        assert_eq!(servers[0].health.failure_backoff, Duration::from_secs(5));
    }

    #[test]
    fn explicit_policy_overrides_the_default() {
        let servers = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
policy = "stream_only""#,
        )
        .unwrap();
        assert_eq!(servers[0].policy, TransportPolicy::StreamOnly);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_name_turns_on_verified_tls() {
        let servers = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
name = "cloudflare-dns.com""#,
        )
        .unwrap();
        let server = &servers[0];
        assert_eq!(server.policy, TransportPolicy::EncryptedFirst);
        assert!(
            server
                .transports
                .contains(&TransportConfig::tls("cloudflare-dns.com"))
        );
        assert!(server.transports.contains(&TransportConfig::udp()));
        assert!(server.transports.contains(&TransportConfig::tcp()));
        #[cfg(feature = "h2")]
        assert!(
            server
                .transports
                .contains(&TransportConfig::https("cloudflare-dns.com", "/dns-query"))
        );
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn a_name_needs_the_tls_feature() {
        let error = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
name = "cloudflare-dns.com""#,
        )
        .unwrap_err();
        assert!(error.contains("tls"), "{error}");
    }

    #[test]
    fn mistakes_are_reported() {
        let error = parse(r#"nameserver = ["not-an-address"]"#).unwrap_err();
        assert!(error.contains("not an IP address"), "{error}");

        let error = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
name = "one.example"
transports = [{ transport = "udp" }]"#,
        )
        .unwrap_err();
        assert!(error.contains("not both"), "{error}");

        let error = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
transports = []"#,
        )
        .unwrap_err();
        assert!(error.contains("empty"), "{error}");

        // A typo is not silently ignored.
        let error = parse(
            r#"[[nameserver]]
address = "1.1.1.1"
nmae = "cloudflare-dns.com""#,
        )
        .unwrap_err();
        assert!(error.contains("nmae"), "{error}");
    }

    fn one(value: &str) -> NameserverConfig {
        value
            .parse()
            .unwrap_or_else(|error| panic!("{value}: {error}"))
    }

    #[test]
    fn plain_urls_and_addresses_with_ports() {
        let server = one("udp://9.9.9.9");
        assert_eq!(server.transports, vec![TransportConfig::udp()]);
        assert_eq!(server.address, "9.9.9.9".parse::<IpAddr>().unwrap());

        assert_eq!(
            one("tcp://[2001:db8::1]:5353").transports,
            vec![TransportConfig::tcp().with_port(5353)]
        );
        assert_eq!(
            one("tcp://[2001:db8::1]").address,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            one("192.0.2.1:5353").transports,
            vec![
                TransportConfig::udp().with_port(5353),
                TransportConfig::tcp().with_port(5353)
            ]
        );
        assert_eq!(one("2001:db8::1").transports.len(), 2);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_urls() {
        let server = one("tls://dns.google@8.8.8.8");
        assert_eq!(server.transports, vec![TransportConfig::tls("dns.google")]);
        assert_eq!(server.address, "8.8.8.8".parse::<IpAddr>().unwrap());

        assert_eq!(
            one("tls://dns.google@8.8.8.8:8853").transports,
            vec![TransportConfig::tls("dns.google").with_port(8853)]
        );
    }

    #[cfg(all(feature = "tls", feature = "h2"))]
    #[test]
    fn https_urls() {
        assert_eq!(
            one("https://dns.google@8.8.8.8").transports,
            vec![TransportConfig::https("dns.google", "/dns-query")]
        );
        assert_eq!(
            one("https://dns.google@[2001:4860:4860::8888]:8443/resolve").transports,
            vec![TransportConfig::https("dns.google", "/resolve").with_port(8443)]
        );
    }

    #[test]
    fn urls_work_in_configuration() {
        let servers = parse(r#"nameserver = ["udp://9.9.9.9", "1.1.1.1"]"#).unwrap();
        assert_eq!(servers[0].transports, vec![TransportConfig::udp()]);
        assert_eq!(servers[1].transports.len(), 2);
    }

    #[test]
    fn bad_urls_are_reported() {
        for (value, expected) in [
            ("ftp://1.1.1.1", "unknown scheme"),
            ("tls://1.1.1.1", "server name"),
            ("https://1.1.1.1", "server name"),
            ("udp://dns.google@1.1.1.1", "not encrypted"),
            ("udp://1.1.1.1/path", "no path"),
            ("tcp://example.com", "not an IP address"),
            ("udp://1.1.1.1:notaport", "not an IP address"),
        ] {
            let error = value.parse::<NameserverConfig>().unwrap_err();
            assert!(error.contains(expected), "{value}: {error}");
        }
    }
}
