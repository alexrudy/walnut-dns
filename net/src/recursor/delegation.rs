//! Zone delegations: which nameservers are authoritative for which zone.
//!
//! A [`Delegation`] is the NS set for a zone, together with whatever glue
//! addresses are known for those nameservers. The recursor asks a
//! [`DelegationCache`] for the closest enclosing delegation of a name, and
//! starts iterating from there. When nothing is cached it falls back to
//! [`RootHints`].

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use walnut_proto::rr::Name;

use crate::cache::BoxError;

/// A nameserver for a delegated zone, and the addresses known for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsEntry {
    /// The nameserver's host name.
    pub name: Name,
    /// Known addresses (glue), each with its own expiry. When empty, the
    /// address must be resolved separately.
    pub addrs: Vec<(IpAddr, Timestamp)>,
}

impl NsEntry {
    /// A nameserver with no known addresses.
    pub fn unresolved(name: Name) -> Self {
        Self {
            name,
            addrs: Vec::new(),
        }
    }

    /// A nameserver with glue addresses which all expire at `expires`.
    pub fn with_glue(
        name: Name,
        addrs: impl IntoIterator<Item = IpAddr>,
        expires: Timestamp,
    ) -> Self {
        Self {
            name,
            addrs: addrs.into_iter().map(|a| (a, expires)).collect(),
        }
    }

    /// Addresses which are still valid at `now`.
    pub fn live_addrs(&self, now: Timestamp) -> impl Iterator<Item = IpAddr> + '_ {
        self.addrs
            .iter()
            .filter(move |(_, expires)| *expires > now)
            .map(|(a, _)| *a)
    }
}

/// The set of nameservers authoritative for `zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The zone apex which is delegated.
    pub zone: Name,
    /// Nameservers, in the order they were learned.
    pub servers: Vec<NsEntry>,
    /// When the NS set itself expires.
    pub expires: Timestamp,
}

impl Delegation {
    /// Construct a delegation.
    pub fn new(zone: Name, servers: Vec<NsEntry>, expires: Timestamp) -> Self {
        Self {
            zone,
            servers,
            expires,
        }
    }

    /// All addresses usable at `now`.
    pub fn addrs(&self, now: Timestamp) -> Vec<IpAddr> {
        self.servers
            .iter()
            .flat_map(|s| s.live_addrs(now))
            .collect()
    }

    /// Nameservers which have no live address at `now`, and so need resolving.
    pub fn unresolved(&self, now: Timestamp) -> impl Iterator<Item = &Name> + '_ {
        self.servers
            .iter()
            .filter(move |s| s.live_addrs(now).next().is_none())
            .map(|s| &s.name)
    }

    /// Whether the NS set has expired at `now`.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires <= now
    }

    /// A copy with expiries clamped to the configured bounds (relative to
    /// `now`), and with already-expired glue dropped.
    pub fn normalized(&self, config: &DelegationConfig, now: Timestamp) -> Self {
        // The root hints are allowed to live as long as `root_ttl`.
        let max_ttl = if self.zone.is_root() {
            config.max_ttl.max(config.root_ttl)
        } else {
            config.max_ttl
        };
        let clamp = |at: Timestamp| {
            let ttl = Duration::try_from(at.duration_since(now)).unwrap_or(Duration::ZERO);
            now + ttl.clamp(config.min_ttl, max_ttl)
        };
        Self {
            zone: self.zone.to_lowercase(),
            expires: clamp(self.expires),
            servers: self
                .servers
                .iter()
                .map(|s| NsEntry {
                    name: s.name.to_lowercase(),
                    addrs: s
                        .addrs
                        .iter()
                        .filter(|(_, e)| *e > now)
                        .map(|(a, e)| (*a, clamp(*e)))
                        .collect(),
                })
                .collect(),
        }
    }
}

/// TTL bounds for cached delegations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DelegationConfig {
    /// Delegations are never cached for less than this.
    #[serde(with = "crate::duration")]
    pub min_ttl: Duration,
    /// Delegations are never cached for longer than this.
    #[serde(with = "crate::duration")]
    pub max_ttl: Duration,
    /// How long seeded root hints are considered valid.
    #[serde(with = "crate::duration")]
    pub root_ttl: Duration,
}

impl Default for DelegationConfig {
    fn default() -> Self {
        Self {
            min_ttl: Duration::from_secs(60),
            max_ttl: Duration::from_secs(2 * 24 * 60 * 60),
            root_ttl: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

/// Storage for delegations.
#[async_trait]
pub trait DelegationCache: Send + Sync {
    /// The delegation for the closest enclosing zone of `name` (inclusive)
    /// which has not expired. Expired entries are skipped so that the search
    /// falls through to a shallower ancestor.
    async fn closest(&self, name: &Name, now: Timestamp) -> Result<Option<Delegation>, BoxError>;

    /// Store a delegation, replacing any existing entry for the same zone.
    async fn insert(&self, delegation: &Delegation, now: Timestamp) -> Result<(), BoxError>;

    /// Remove expired entries. May do nothing.
    #[expect(unused_variables)]
    async fn cleanup(&self, now: Timestamp) -> Result<(), BoxError> {
        Ok(())
    }
}

/// The names to try as `zone`, from `name` itself up to and including the root.
pub(crate) fn ancestors(name: &Name) -> Vec<Name> {
    let mut out = Vec::new();
    let mut current = name.to_lowercase();
    loop {
        let root = current.is_root();
        let next = current.base_name();
        out.push(current);
        if root {
            break;
        }
        current = next;
    }
    out
}

/// A process-local delegation cache.
#[derive(Debug, Default)]
pub struct MemoryDelegationCache {
    config: DelegationConfig,
    entries: RwLock<BTreeMap<Name, Delegation>>,
}

impl MemoryDelegationCache {
    /// An empty cache.
    pub fn new(config: DelegationConfig) -> Self {
        Self {
            config,
            entries: Default::default(),
        }
    }

    /// A cache seeded with the root hints.
    pub fn with_roots(config: DelegationConfig, now: Timestamp) -> Self {
        let cache = Self::new(config);
        let roots = RootHints::compiled_in().delegation(&cache.config, now);
        cache
            .entries
            .write()
            .unwrap()
            .insert(roots.zone.clone(), roots);
        cache
    }
}

#[async_trait]
impl DelegationCache for MemoryDelegationCache {
    async fn closest(&self, name: &Name, now: Timestamp) -> Result<Option<Delegation>, BoxError> {
        let entries = self.entries.read().unwrap();
        Ok(ancestors(name)
            .iter()
            .filter_map(|zone| entries.get(zone))
            .find(|d| !d.is_expired(now))
            .map(|d| Delegation {
                servers: d
                    .servers
                    .iter()
                    .map(|s| NsEntry {
                        name: s.name.clone(),
                        addrs: s.addrs.iter().filter(|(_, e)| *e > now).cloned().collect(),
                    })
                    .collect(),
                ..d.clone()
            }))
    }

    async fn insert(&self, delegation: &Delegation, now: Timestamp) -> Result<(), BoxError> {
        let d = delegation.normalized(&self.config, now);
        self.entries.write().unwrap().insert(d.zone.clone(), d);
        Ok(())
    }

    async fn cleanup(&self, now: Timestamp) -> Result<(), BoxError> {
        self.entries
            .write()
            .unwrap()
            .retain(|_, d| !d.is_expired(now));
        Ok(())
    }
}

/// The IANA root server hints.
#[derive(Debug, Clone)]
pub struct RootHints {
    servers: Vec<(Name, Vec<IpAddr>)>,
}

/// Root servers from <https://www.iana.org/domains/root/files> (named.root,
/// root zone version 2026111201). Letters a..m.
const ROOT_SERVERS: [(&str, &str, &str); 13] = [
    ("a", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b", "170.247.170.2", "2801:1b8:10::b"),
    ("c", "192.33.4.12", "2001:500:2::c"),
    ("d", "199.7.91.13", "2001:500:2d::d"),
    ("e", "192.203.230.10", "2001:500:a8::e"),
    ("f", "192.5.5.241", "2001:500:2f::f"),
    ("g", "192.112.36.4", "2001:500:12::d0d"),
    ("h", "198.97.190.53", "2001:500:1::53"),
    ("i", "192.36.148.17", "2001:7fe::53"),
    ("j", "192.58.128.30", "2001:503:c27::2:30"),
    ("k", "193.0.14.129", "2001:7fd::1"),
    ("l", "199.7.83.42", "2001:500:9f::42"),
    ("m", "202.12.27.33", "2001:dc3::35"),
];

impl RootHints {
    /// The root hints compiled into this crate.
    pub fn compiled_in() -> Self {
        let servers = ROOT_SERVERS
            .iter()
            .map(|(letter, v4, v6)| {
                let name: Name = format!("{letter}.root-servers.net.")
                    .parse()
                    .expect("valid root server name");
                let addrs = vec![v4.parse().expect("valid v4"), v6.parse().expect("valid v6")];
                (name, addrs)
            })
            .collect();
        Self { servers }
    }

    /// Custom hints, e.g. for a private root or tests.
    pub fn new(servers: Vec<(Name, Vec<IpAddr>)>) -> Self {
        Self { servers }
    }

    /// The hints as a delegation for `.`, valid for `config.root_ttl`.
    pub fn delegation(&self, config: &DelegationConfig, now: Timestamp) -> Delegation {
        let expires = now + config.root_ttl;
        Delegation {
            zone: Name::root(),
            expires,
            servers: self
                .servers
                .iter()
                .map(|(n, a)| NsEntry::with_glue(n.clone(), a.iter().copied(), expires))
                .collect(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jiff::SignedDuration;

    pub(crate) fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    pub(crate) fn delegation(zone: &str, ns: &[(&str, &[&str])], expires: Timestamp) -> Delegation {
        Delegation::new(
            name(zone),
            ns.iter()
                .map(|(n, a)| {
                    NsEntry::with_glue(name(n), a.iter().map(|a| a.parse().unwrap()), expires)
                })
                .collect(),
            expires,
        )
    }

    /// Behavioural tests every `DelegationCache` must pass.
    pub(crate) async fn conformance<C: DelegationCache>(cache: &C, config: &DelegationConfig) {
        let now = Timestamp::now();
        let hour = SignedDuration::from_hours(1);

        // Seed: only the roots.
        let roots = RootHints::compiled_in().delegation(config, now);
        cache.insert(&roots, now).await.unwrap();
        let d = cache
            .closest(&name("www.example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());
        assert_eq!(d.servers.len(), 13);
        assert_eq!(d.addrs(now).len(), 26);

        // Closest ancestor wins, inclusive of the name itself.
        cache
            .insert(
                &delegation("com.", &[("a.gtld.net.", &["192.0.2.1"])], now + hour),
                now,
            )
            .await
            .unwrap();
        cache
            .insert(
                &delegation(
                    "Example.COM.",
                    &[("ns1.example.com.", &["192.0.2.2"])],
                    now + hour,
                ),
                now,
            )
            .await
            .unwrap();
        let d = cache
            .closest(&name("www.example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.zone, name("example.com."));
        let d = cache
            .closest(&name("EXAMPLE.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.zone, name("example.com."));
        let d = cache
            .closest(&name("other.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.zone, name("com."));
        let d = cache
            .closest(&name("example.org."), now)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());

        // Expired entries fall through to the parent.
        let later = now + hour + SignedDuration::from_secs(1);
        let d = cache
            .closest(&name("www.example.com."), later)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());

        // Replacement, not merge.
        cache
            .insert(
                &delegation(
                    "example.com.",
                    &[("ns9.example.com.", &["192.0.2.9"])],
                    now + hour,
                ),
                now,
            )
            .await
            .unwrap();
        let d = cache
            .closest(&name("example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.servers.len(), 1);
        assert_eq!(d.servers[0].name, name("ns9.example.com."));

        // Glue expiry keeps the NS name but drops the address.
        let mut g = delegation(
            "glue.test.",
            &[("ns.glue.test.", &["192.0.2.3"])],
            now + hour,
        );
        g.servers[0].addrs[0].1 = now + SignedDuration::from_mins(5);
        g.servers
            .push(NsEntry::unresolved(name("ns.elsewhere.net.")));
        cache.insert(&g, now).await.unwrap();
        let d = cache
            .closest(&name("glue.test."), now + SignedDuration::from_mins(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.zone, name("glue.test."));
        assert_eq!(d.servers.len(), 2);
        assert!(d.addrs(now + SignedDuration::from_mins(10)).is_empty());
        let unresolved: Vec<_> = d
            .unresolved(now + SignedDuration::from_mins(10))
            .cloned()
            .collect();
        assert_eq!(
            unresolved,
            vec![name("ns.glue.test."), name("ns.elsewhere.net.")]
        );

        // TTL clamping: min and max.
        let short = delegation(
            "short.test.",
            &[("ns.short.test.", &["192.0.2.4"])],
            now + SignedDuration::from_secs(1),
        );
        cache.insert(&short, now).await.unwrap();
        let d = cache
            .closest(&name("short.test."), now + SignedDuration::from_secs(30))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.zone, name("short.test."));
        let d = cache
            .closest(
                &name("short.test."),
                now + config.min_ttl + SignedDuration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());

        let long = delegation(
            "long.test.",
            &[("ns.long.test.", &["192.0.2.5"])],
            now + SignedDuration::from_hours(24 * 365),
        );
        cache.insert(&long, now).await.unwrap();
        let after_max = now + config.max_ttl + SignedDuration::from_secs(1);
        let d = cache
            .closest(&name("long.test."), after_max)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());

        // Cleanup removes expired entries.
        cache.cleanup(later).await.unwrap();
        let d = cache
            .closest(&name("www.example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());
    }

    #[test]
    fn ancestors_walk_to_root() {
        let names: Vec<_> = ancestors(&name("A.b.Example."))
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(names, ["a.b.example.", "b.example.", "example.", "."]);
        assert_eq!(ancestors(&Name::root()).len(), 1);
    }

    #[test]
    fn root_hints_are_complete() {
        let config = DelegationConfig::default();
        let now = Timestamp::now();
        let d = RootHints::compiled_in().delegation(&config, now);
        assert!(d.zone.is_root());
        assert_eq!(d.servers.len(), 13);
        assert!(d.servers.iter().all(|s| s.addrs.len() == 2));
        assert_eq!(d.unresolved(now).count(), 0);
        assert_eq!(d.expires, now + config.root_ttl);
    }

    #[test]
    fn config_durations_are_human_readable() {
        let c: DelegationConfig =
            serde_json::from_str(r#"{"min_ttl":"2m","max_ttl":"1day"}"#).unwrap();
        assert_eq!(c.min_ttl, Duration::from_secs(120));
        assert_eq!(c.max_ttl, Duration::from_secs(86400));
        assert_eq!(c.root_ttl, DelegationConfig::default().root_ttl);
    }

    #[tokio::test]
    async fn memory_cache_conformance() {
        let config = DelegationConfig::default();
        conformance(&MemoryDelegationCache::new(config.clone()), &config).await;
    }

    #[tokio::test]
    async fn memory_cache_with_roots() {
        let config = DelegationConfig::default();
        let now = Timestamp::now();
        let cache = MemoryDelegationCache::with_roots(config, now);
        let d = cache
            .closest(&name("example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());
    }
}
