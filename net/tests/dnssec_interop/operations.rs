//! Operating a signed zone with the real `walnut` and `walnut-server` binaries: enable it,
//! edit it, and let its signatures run out, while `delv` keeps checking.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};
use walnut_dns::database::{
    DnsSecKeyStore, KeyRole, KeyState, MasterKey, StoredKey, ZonePersistence, ZoneSigner, immediate,
};
use walnut_proto::dnssec::rdata::DNSKEY;

use crate::support::{self, ORIGIN, TestServer, name, require};

const WALNUT: &str = env!("CARGO_BIN_EXE_walnut");
const WALNUT_SERVER: &str = env!("CARGO_BIN_EXE_walnut-server");

struct Installation {
    directory: tempfile::TempDir,
}

impl Installation {
    fn path(&self, file: &str) -> PathBuf {
        self.directory.path().join(file)
    }

    async fn walnut(&self, args: &[&str]) -> support::Ran {
        support::run(
            Command::new(WALNUT)
                .current_dir(self.directory.path())
                .args(args),
        )
        .await
    }

    /// `walnut zone` with the database and master key, which must succeed.
    async fn zone(&self, args: &[&str]) -> String {
        let ran = self
            .walnut(
                &[
                    &[
                        "zone",
                        "--db",
                        "zones.db",
                        "--master-key-file",
                        "master.key",
                    ],
                    args,
                ]
                .concat(),
            )
            .await;
        assert!(ran.success, "walnut zone {args:?}:\n{}", ran.output);
        ran.output
    }

    async fn load(&self, address: &str) {
        let zone = format!(
            "$TTL 300\n\
             @    IN SOA ns admin 1 3600 600 86400 300\n\
             @    IN NS  ns\n\
             ns   IN A   192.0.2.1\n\
             www  IN A   {address}\n"
        );
        std::fs::write(self.path("zone"), zone).unwrap();
        self.zone(&["load", "zone", ORIGIN, "--type", "primary"])
            .await;
    }

    fn keys(&self) -> Vec<StoredKey> {
        let connection = rusqlite::Connection::open(self.path("zones.db")).unwrap();
        let id = ZonePersistence::new(&connection)
            .ids(&name(ORIGIN))
            .unwrap()[0];
        DnsSecKeyStore::new(&connection).keys(id).unwrap()
    }

    /// The oldest key, which is the KSK or CSK until it is replaced.
    fn dnskey(&self) -> DNSKEY {
        self.keys()[0].dnskey()
    }

    /// Begin a rollover as if it had been begun a day ago, so that caches have since had
    /// time to learn the new key. Returns its tag.
    fn start_rollover_yesterday(&self, role: KeyRole) -> u16 {
        let key = MasterKey::from_file(&self.path("master.key")).unwrap();
        let signer = ZoneSigner::new(Arc::new(key));
        let mut connection = rusqlite::Connection::open(self.path("zones.db")).unwrap();
        let past = jiff::Timestamp::now() - Duration::from_secs(86400);
        immediate(&mut connection, |tx| {
            let id = ZonePersistence::new(tx).ids(&name(ORIGIN))?[0];
            signer.start_rollover(tx, id, role, past)
        })
        .unwrap()
        .key_tag
    }

    /// Sign the zone as if it were thirty days ago.
    fn sign_in_the_past(&self) {
        let key = MasterKey::from_file(&self.path("master.key")).unwrap();
        let signer = ZoneSigner::new(Arc::new(key));
        let mut connection = rusqlite::Connection::open(self.path("zones.db")).unwrap();
        let past = jiff::Timestamp::now() - Duration::from_secs(30 * 86400);
        immediate(&mut connection, |tx| {
            let id = ZonePersistence::new(tx).ids(&name(ORIGIN))?[0];
            signer.sign(tx, id, past)
        })
        .unwrap();
    }

    /// Start `walnut-server`, with or without a signing schedule.
    async fn serve(&self, signing: bool) -> (Child, TestServer) {
        // Ask for a free port, and give it to the server.
        let address: SocketAddr = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let mut config = format!("database = \"zones.db\"\nlisten = \"{address}\"\n");
        if signing {
            config.push_str("[dnssec]\nmaster_key_file = \"master.key\"\ninterval = \"1s\"\n");
        }
        std::fs::write(self.path("server.toml"), config).unwrap();

        let mut server = Command::new(WALNUT_SERVER)
            .arg("--cfg")
            .arg(self.path("server.toml"))
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let ready = async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.starts_with("Server started") {
                    return;
                }
            }
            panic!("walnut-server did not start");
        };
        tokio::time::timeout(Duration::from_secs(30), ready)
            .await
            .expect("walnut-server did not start in time");
        // Keep draining, so the server is never blocked writing its log.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        (server, TestServer::external(address))
    }
}

/// What `delv` says about `www`, trusting the zone's key.
async fn check(delv: &Path, installation: &Installation, server: &TestServer) -> Option<String> {
    let dnskey = installation.dnskey();
    let delv = delv.to_path_buf();
    support::delv(&delv, server, &dnskey, "www.example.com.", "A").await
}

#[track_caller]
fn assert_validated(output: &str, address: &str) {
    assert!(output.contains("; fully validated"), "{output}");
    assert!(output.contains(address), "{output}");
}

#[tokio::test]
async fn an_operated_zone_stays_valid() {
    let Some(delv) = require("delv") else {
        return;
    };
    let installation = Installation {
        directory: tempfile::tempdir().unwrap(),
    };
    let ran = installation.walnut(&["master-key", "master.key"]).await;
    assert!(ran.success, "{}", ran.output);

    installation.load("192.0.2.10").await;
    let enabled = installation.zone(&["dnssec", "enable", ORIGIN]).await;
    for record in ["IN DS ", "IN CDS ", "IN CDNSKEY 257 3 13 "] {
        assert!(enabled.contains(record), "{enabled}");
    }

    let (server, address) = installation.serve(true).await;
    let Some(output) = check(&delv, &installation, &address).await else {
        return;
    };
    assert_validated(&output, "192.0.2.10");

    // An edit, through the command line, with the server running.
    installation.load("192.0.2.11").await;
    let output = check(&delv, &installation, &address).await.unwrap();
    assert_validated(&output, "192.0.2.11");

    // The schedule notices signatures which have run out.
    installation.sign_in_the_past();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let output = check(&delv, &installation, &address).await.unwrap();
    assert_validated(&output, "192.0.2.11");
    drop(server);

    // Without a schedule they stay run out, which shows that `delv` minds.
    installation.sign_in_the_past();
    let (server, address) = installation.serve(false).await;
    let output = check(&delv, &installation, &address).await.unwrap();
    assert!(!output.contains("; fully validated"), "{output}");
    let status = installation.zone(&["dnssec", "status", ORIGIN]).await;
    assert!(status.contains("Signatures EXPIRED"), "{status}");
    drop(server);

    // A server which has been away signs before it serves.
    let (_server, address) = installation.serve(true).await;
    let output = check(&delv, &installation, &address).await.unwrap();
    assert_validated(&output, "192.0.2.11");
}

/// The key tags which signed `www`, as the server answers now.
async fn signers(dig: &PathBuf, server: &TestServer) -> Vec<u16> {
    support::dig(dig, server, &["www.example.com.", "A", "+dnssec"])
        .await
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.get(3) == Some(&"RRSIG")).then(|| fields[10].parse().unwrap())
        })
        .collect()
}

/// An installation with a signed zone.
async fn enabled(options: &[&str]) -> Installation {
    let installation = Installation {
        directory: tempfile::tempdir().unwrap(),
    };
    let ran = installation.walnut(&["master-key", "master.key"]).await;
    assert!(ran.success, "{}", ran.output);
    installation.load("192.0.2.10").await;
    installation
        .zone(&[&["dnssec", "enable", ORIGIN], options].concat())
        .await;
    installation
}

/// A validator with either trust anchor accepts the zone while both keys sign, and only
/// the new one once the old has gone.
#[tokio::test]
async fn a_combined_key_rolls_over() {
    let Some(delv) = require("delv") else {
        return;
    };
    let installation = enabled(&[]).await;
    let (_server, address) = installation.serve(true).await;
    let old = installation.dnskey();

    let tag = installation.start_rollover_yesterday(KeyRole::Combined);
    let new = installation.keys()[1].dnskey();
    for anchor in [&old, &new] {
        let Some(output) = support::delv(&delv, &address, anchor, "www.example.com.", "A").await
        else {
            return;
        };
        assert_validated(&output, "192.0.2.10");
    }

    installation
        .zone(&[
            "dnssec",
            "key",
            "ds-published",
            ORIGIN,
            &tag.to_string(),
            "--ds-ttl",
            "0s",
        ])
        .await;
    assert_eq!(installation.keys()[0].state, KeyState::Retired);

    let output = support::delv(&delv, &address, &new, "www.example.com.", "A")
        .await
        .unwrap();
    assert_validated(&output, "192.0.2.10");
    let output = support::delv(&delv, &address, &old, "www.example.com.", "A")
        .await
        .unwrap();
    assert!(!output.contains("; fully validated"), "{output}");
}

/// The server's schedule switches to the new zone signing key by itself.
#[tokio::test]
async fn the_server_rolls_a_zone_signing_key_over() {
    let (Some(delv), Some(dig)) = (require("delv"), require("dig")) else {
        return;
    };
    let installation = enabled(&["--split"]).await;
    let (_server, address) = installation.serve(true).await;
    let before = signers(&dig, &address).await;
    assert_eq!(before.len(), 1);

    let tag = installation.start_rollover_yesterday(KeyRole::ZoneSigning);
    tokio::time::sleep(Duration::from_secs(3)).await;

    assert_eq!(signers(&dig, &address).await, [tag]);
    let Some(output) = check(&delv, &installation, &address).await else {
        return;
    };
    assert_validated(&output, "192.0.2.10");
}

/// The commands which would leave resolvers rejecting the zone ask first.
#[tokio::test]
async fn dangerous_commands_need_confirmation() {
    let installation = Installation {
        directory: tempfile::tempdir().unwrap(),
    };
    let ran = installation.walnut(&["master-key", "master.key"]).await;
    assert!(ran.success, "{}", ran.output);
    installation.load("192.0.2.10").await;
    installation
        .zone(&["dnssec", "enable", ORIGIN, "--nsec3"])
        .await;
    installation
        .zone(&["dnssec", "key", "generate", ORIGIN])
        .await;

    let list = installation.zone(&["dnssec", "key", "list", ORIGIN]).await;
    let tag = list
        .lines()
        .find_map(|line| line.split_whitespace().next()?.parse::<u16>().ok())
        .expect("a key tag")
        .to_string();

    let base = [
        "zone",
        "--db",
        "zones.db",
        "--master-key-file",
        "master.key",
        "dnssec",
    ];
    let retire = installation
        .walnut(&[&base[..], &["key", "retire", ORIGIN, &tag]].concat())
        .await;
    assert!(
        !retire.success && retire.output.contains("--yes"),
        "{}",
        retire.output
    );
    let disable = installation
        .walnut(&[&base[..], &["disable", ORIGIN]].concat())
        .await;
    assert!(
        !disable.success && disable.output.contains("--yes"),
        "{}",
        disable.output
    );

    installation
        .zone(&["dnssec", "key", "retire", ORIGIN, &tag, "--yes"])
        .await;
    installation
        .zone(&["dnssec", "disable", ORIGIN, "--yes"])
        .await;
    let status = installation.zone(&["dnssec", "status", ORIGIN]).await;
    assert!(status.contains("DNSSEC: disabled"), "{status}");

    // A signed zone cannot be replaced without the key to sign the replacement.
    installation.zone(&["dnssec", "enable", ORIGIN]).await;
    let load = installation
        .walnut(&[
            "zone", "--db", "zones.db", "load", "zone", ORIGIN, "--type", "primary",
        ])
        .await;
    assert!(
        !load.success && load.output.contains("DNSSEC"),
        "{}",
        load.output
    );
}
