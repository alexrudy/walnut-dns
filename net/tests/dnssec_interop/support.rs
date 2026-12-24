//! Fixture zones, an in-process server, and wrappers around independent DNSSEC tools.

use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chateau::server::Server;
use chateau::services::SharedService;
use tempfile::TempDir;
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;
use tokio::task::JoinHandle;

use walnut_dns::Catalog;
use walnut_dns::authority::{DnsSecZone, NxProofKind, Records as _};
use walnut_dns::catalog::CatalogManager as _;
use walnut_dns::database::{DnsKey, KeyRole, SqliteStore};
use walnut_dns::messages::server::Decoded;
use walnut_dns::server::stream::DnsOverStream;
use walnut_dns::server::udp::{DnsOverUdp, UdpListener};
use walnut_dns::server::{
    CatalogService, MessageMetadataLayer, ValidateLookupLayer, ValidateRequestLayer,
};
use walnut_dns::services::edns::EdnsLayer;
use walnut_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS};
use walnut_proto::dnssec::{
    Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm, PublicKey as _,
};
use walnut_proto::op::Message;
use walnut_proto::rr::rdata::{A, CNAME, NS, SOA};
use walnut_proto::rr::{Name, RData, Record, SerialNumber, Zone, ZoneType};

pub const ORIGIN: &str = "example.com.";
const SECURE: &str = "secure.example.com.";
const INSECURE: &str = "insecure.example.com.";
const ALGORITHM: Algorithm = Algorithm::ECDSAP256SHA256;

/// Which records prove that something does not exist.
#[derive(Debug, Clone, Copy)]
pub enum Proof {
    Nsec,
    Nsec3,
    /// NSEC3 which leaves insecure delegations out of the chain.
    Nsec3OptOut,
}

impl From<Proof> for NxProofKind {
    fn from(proof: Proof) -> Self {
        match proof {
            Proof::Nsec => NxProofKind::Nsec,
            Proof::Nsec3 => NxProofKind::nsec3(),
            Proof::Nsec3OptOut => NxProofKind::Nsec3 {
                algorithm: Nsec3HashAlgorithm::SHA1,
                salt: Arc::from([]),
                iterations: 0,
                opt_out: true,
            },
        }
    }
}

/// How a zone's keys divide the signing.
#[derive(Debug, Clone, Copy)]
pub enum Keys {
    Combined,
    Split,
}

pub fn name(name: &str) -> Name {
    name.parse().unwrap()
}

fn a(last: u8) -> RData {
    RData::A(A::new(192, 0, 2, last))
}

fn ns(target: &str) -> RData {
    RData::NS(NS(name(target)))
}

fn zone(origin: &str, records: Vec<(&str, RData)>) -> Zone {
    let origin = name(origin);
    let soa = SOA::new(
        name(&format!("ns.{origin}")),
        name(&format!("admin.{origin}")),
        1,
        3600,
        600,
        86400,
        300,
    );
    let mut zone = Zone::empty(
        origin.clone(),
        Record::from_rdata(origin, 3600.into(), soa),
        ZoneType::Primary,
        true,
    );
    for (owner, rdata) in records {
        let record = Record::from_rdata(name(owner), 300.into(), rdata);
        zone.upsert(record, SerialNumber::from(1)).unwrap();
    }
    zone
}

/// The signing keys of one zone.
pub struct ZoneKeys {
    /// The key a parent's DS, or a trust anchor, refers to.
    pub dnskey: DNSKEY,
    signers: Vec<DnssecSigner>,
}

impl ZoneKeys {
    pub fn generate(origin: &str, keys: Keys) -> Self {
        let roles: &[KeyRole] = match keys {
            Keys::Combined => &[KeyRole::Combined],
            Keys::Split => &[KeyRole::KeySigning, KeyRole::ZoneSigning],
        };
        let signers: Vec<DnssecSigner> = roles
            .iter()
            .map(|&role| {
                DnsKey::generate(role)
                    .unwrap()
                    .signer(name(origin))
                    .unwrap()
            })
            .collect();
        Self {
            dnskey: signers[0].dnskey().clone(),
            signers,
        }
    }

    /// The DS record a parent would publish for these keys.
    pub fn ds(&self, owner: &str) -> DS {
        DS::from_key(self.dnskey.public_key(), &name(owner), DigestType::SHA256).unwrap()
    }

    fn sign(self, zone: Zone, proof: Proof) -> Zone {
        let mut signed = DnsSecZone::new(zone);
        signed.set_nx_proof_kind(Some(proof.into()));
        for signer in self.signers {
            signed.add_zone_signing_key(signer).unwrap();
        }
        signed.secure_zone().unwrap();
        signed.as_ref().clone()
    }
}

/// A zone with nothing unusual in it: no wildcard, delegation or empty non-terminal.
pub fn flat_zone(proof: Proof) -> Zone {
    let zone = zone(
        ORIGIN,
        vec![
            (ORIGIN, ns("ns.example.com.")),
            ("ns.example.com.", a(1)),
            ("www.example.com.", a(10)),
        ],
    );
    ZoneKeys::generate(ORIGIN, Keys::Combined).sign(zone, proof)
}

/// The fixture: a signed parent, with a signed child and an unsigned child below it.
pub struct Fixture {
    pub parent: Zone,
    pub secure: Zone,
    pub insecure: Zone,
    pub dnskey: DNSKEY,
    pub ds: DS,
}

impl Fixture {
    pub fn new(proof: Proof) -> Self {
        Self::with_keys(proof, Keys::Combined)
    }

    pub fn with_keys(proof: Proof, keys: Keys) -> Self {
        let key = ZoneKeys::generate(ORIGIN, keys);
        let child_key = ZoneKeys::generate(SECURE, keys);
        let child_ds = RData::DNSSEC(DNSSECRData::DS(child_key.ds(SECURE)));
        let dnskey = key.dnskey.clone();
        let ds = key.ds(ORIGIN);

        let parent = zone(
            ORIGIN,
            vec![
                (ORIGIN, ns("ns.example.com.")),
                ("ns.example.com.", a(1)),
                ("www.example.com.", a(10)),
                (
                    "alias.example.com.",
                    RData::CNAME(CNAME(name("www.example.com."))),
                ),
                ("*.wild.example.com.", a(20)),
                // A wildcard which is itself an empty non-terminal.
                ("host.*.hollow.example.com.", a(22)),
                (
                    "dangling.example.com.",
                    RData::CNAME(CNAME(name("missing.example.com."))),
                ),
                (
                    "to-wild.example.com.",
                    RData::CNAME(CNAME(name("any.wild.example.com."))),
                ),
                // Makes `ent.example.com.` an empty non-terminal.
                ("host.ent.example.com.", a(21)),
                (SECURE, ns("ns.secure.example.com.")),
                (SECURE, child_ds),
                ("ns.secure.example.com.", a(2)),
                (INSECURE, ns("ns.insecure.example.com.")),
                ("ns.insecure.example.com.", a(3)),
            ],
        );
        let secure = zone(
            SECURE,
            vec![
                (SECURE, ns("ns.secure.example.com.")),
                ("ns.secure.example.com.", a(2)),
                ("www.secure.example.com.", a(30)),
            ],
        );
        let insecure = zone(
            INSECURE,
            vec![
                (INSECURE, ns("ns.insecure.example.com.")),
                ("ns.insecure.example.com.", a(3)),
                ("www.insecure.example.com.", a(40)),
            ],
        );

        Self {
            parent: key.sign(parent, proof),
            secure: child_key.sign(secure, proof),
            insecure,
            dnskey,
            ds,
        }
    }
}

/// An authoritative server for some zones, which it reads from SQLite on every query.
pub struct TestServer {
    pub addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl TestServer {
    /// A server which something else is running.
    #[cfg(feature = "cli")]
    pub fn external(addr: SocketAddr) -> Self {
        Self {
            addr,
            tasks: Vec::new(),
        }
    }

    pub async fn start(zones: &[&Zone]) -> Self {
        let store = SqliteStore::new_in_memory().await.unwrap();
        for zone in zones {
            store.insert(zone).await.unwrap();
        }

        let service: SharedService<_, _, _> = SharedService::new(
            tower::ServiceBuilder::new()
                .map_request(|incoming: Decoded<Message>| incoming.into_inner())
                .layer(MessageMetadataLayer::new())
                .layer(EdnsLayer::new())
                .layer(ValidateRequestLayer::new())
                .layer(ValidateLookupLayer::new())
                .service(CatalogService::new(Catalog::new(store))),
        );

        let (udp_socket, tcp_listener) = bind().await;
        let addr = udp_socket.local_addr().unwrap();

        let udp = Server::builder()
            .with_shared_service(service.clone())
            .with_acceptor(UdpListener::new(udp_socket.into()))
            .with_protocol(DnsOverUdp::new())
            .with_tokio();
        let tcp = Server::builder()
            .with_shared_service(service)
            .with_acceptor(tcp_listener)
            .with_protocol(DnsOverStream::tcp())
            .with_tokio();

        let tasks = vec![
            tokio::spawn(async move {
                udp.await.unwrap();
            }),
            tokio::spawn(async move {
                tcp.await.unwrap();
            }),
        ];

        Self { addr, tasks }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Bind UDP and TCP on one free port: the tools expect both at the same address.
async fn bind() -> (UdpSocket, TcpListener) {
    for _ in 0..16 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
            return (udp, tcp);
        }
    }
    panic!("no port free for both UDP and TCP");
}

/// Find a tool, in `PATH` or where its package installs it.
///
/// A missing tool skips the test on a developer's machine, and fails it in CI, so that
/// CI cannot silently stop checking anything.
pub fn require(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path)
        .chain(["/usr/sbin", "/opt/homebrew/sbin", "/usr/local/sbin"].map(PathBuf::from))
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file());

    if found.is_none() {
        skip(&format!("{tool} is not installed"));
    }
    found
}

/// Skip the test, or fail it in CI, because a tool cannot do its job here.
fn skip(why: &str) {
    assert!(
        std::env::var_os("CI").is_none_or(|ci| ci.is_empty()),
        "{why}, and CI must run every DNSSEC check"
    );
    // Written directly, so that the test harness does not capture it.
    let _ = writeln!(std::io::stderr(), "SKIPPED: {why}");
}

/// What a tool did: whether it exited successfully, and everything it printed.
pub struct Ran {
    pub success: bool,
    pub output: String,
}

pub async fn run(command: &mut Command) -> Ran {
    let output = tokio::time::timeout(Duration::from_secs(30), command.kill_on_drop(true).output())
        .await
        .expect("tool timed out")
        .expect("tool did not start");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ran {
        success: output.status.success(),
        output: text,
    }
}

pub async fn dig(dig: &PathBuf, server: &TestServer, args: &[&str]) -> String {
    let ran = run(Command::new(dig)
        .arg(format!("@{}", server.addr.ip()))
        .args(["-p", &server.addr.port().to_string()])
        .args(["+time=5", "+tries=1"])
        .args(args))
    .await;
    assert!(ran.success, "dig failed:\n{}", ran.output);
    ran.output
}

/// Transfer a zone from the server, and write it to a master file for a zone checker.
pub async fn transfer(dig_path: &PathBuf, server: &TestServer) -> (TempDir, PathBuf) {
    let output = dig(dig_path, server, &[ORIGIN, "AXFR", "+dnssec"]).await;
    let records: Vec<&str> = output
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with(';'))
        .collect();
    assert!(records.len() > 1, "no zone transferred:\n{output}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zone");
    // A transfer repeats the SOA at the end, which a master file must not.
    std::fs::write(&path, records[..records.len() - 1].join("\n") + "\n").unwrap();
    (dir, path)
}

/// Run `delv` against the server, trusting only the given key.
///
/// Returns `None`, and skips the test, if this `delv` cannot check our signatures.
pub async fn delv(
    delv: &PathBuf,
    server: &TestServer,
    dnskey: &DNSKEY,
    owner: &str,
    record_type: &str,
) -> Option<String> {
    let version = run(Command::new(delv).arg("-v")).await.output;
    let mut numbers = version
        .trim()
        .trim_start_matches("delv ")
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));

    let key = data_encoding::BASE64.encode(dnskey.public_key().public_bytes());
    let flags = dnskey.flags();
    let algorithm = u8::from(ALGORITHM);
    // BIND 9.16 replaced `trusted-keys` with `trust-anchors`.
    let anchor = if version < (9, 16) {
        format!("trusted-keys {{ \"{ORIGIN}\" {flags} 3 {algorithm} \"{key}\"; }};\n")
    } else {
        format!("trust-anchors {{ \"{ORIGIN}\" static-key {flags} 3 {algorithm} \"{key}\"; }};\n")
    };

    let dir = tempfile::tempdir().unwrap();
    let anchor_file = dir.path().join("anchor");
    std::fs::write(&anchor_file, anchor).unwrap();

    let output = run(Command::new(delv)
        .arg(format!("@{}", server.addr.ip()))
        .args(["-p", &server.addr.port().to_string()])
        .arg("-a")
        .arg(&anchor_file)
        .arg(format!("+root={ORIGIN}"))
        .args([owner, record_type]))
    .await
    .output;

    // Some builds, Apple's among them, have no ECDSA support.
    if output.contains("no crypto support") {
        skip(&format!("{} was built without ECDSA", delv.display()));
        return None;
    }
    Some(output)
}

/// Resolve a name as a validating resolver would, using `unbound-host`.
///
/// The parent and the children are on separate servers, so that DS records can only come
/// from the parent.
pub async fn resolve(
    unbound_host: &PathBuf,
    parent: &TestServer,
    children: &TestServer,
    ds: &DS,
    owner: &str,
) -> String {
    let dir = tempfile::tempdir().unwrap();
    let digest = data_encoding::HEXUPPER.encode(ds.digest());
    let anchor = format!(
        "{ORIGIN} 3600 IN DS {} {} {} {digest}",
        ds.key_tag(),
        u8::from(ds.algorithm()),
        u8::from(ds.digest_type()),
    );

    let mut config = format!(
        "server:\n  \
           directory: \"{}\"\n  \
           chroot: \"\"\n  \
           username: \"\"\n  \
           do-ip6: no\n  \
           do-not-query-localhost: no\n  \
           module-config: \"validator iterator\"\n  \
           trust-anchor: \"{anchor}\"\n",
        dir.path().display(),
    );
    for (zone, server) in [(ORIGIN, parent), (SECURE, children), (INSECURE, children)] {
        config.push_str(&format!(
            "stub-zone:\n  name: \"{zone}\"\n  stub-addr: {}@{}\n",
            server.addr.ip(),
            server.addr.port(),
        ));
    }
    let config_file = dir.path().join("unbound.conf");
    std::fs::write(&config_file, config).unwrap();

    run(Command::new(unbound_host)
        .arg("-C")
        .arg(&config_file)
        .args(["-v", "-t", "A", owner]))
    .await
    .output
}
