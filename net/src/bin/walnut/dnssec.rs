//! `walnut master-key` and `walnut zone dnssec`: keys and signing.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use clap::{ArgMatches, arg};
use jiff::Timestamp;
use walnut_dns::{
    SqliteStore, ZoneInfo as _,
    authority::NxProofKind,
    database::{
        DnsSecKeyStore, KeyRole, KeyState, MasterKey, SignError, SignReport, StoredKey,
        ZonePersistence, ZoneSigner, immediate, zone_status,
    },
};
use walnut_proto::dnssec::rdata::{CDNSKEY, CDS, DS};
use walnut_proto::dnssec::{DigestType, PublicKey as _};
use walnut_proto::rr::{Name, ZoneID};

type Result<T = (), E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

fn duration(text: &str) -> Result<Duration, humantime::DurationError> {
    humantime::parse_duration(text)
}

/// The `master-key` command.
pub fn master_key_command() -> clap::Command {
    clap::Command::new("master-key")
        .about("Create the master key which encrypts DNSSEC signing keys")
        .arg(
            arg!(<PATH> "File to create. Keep it out of the database's backups")
                .value_parser(clap::value_parser!(PathBuf)),
        )
}

/// Run `master-key`.
pub fn create_master_key(args: &ArgMatches) -> Result<(), ()> {
    let path: &PathBuf = args.get_one("PATH").expect("PATH is required");
    match MasterKey::generate_file(path) {
        Ok(_) => {
            println!("Master key written to {}", path.display());
            Ok(())
        }
        Err(error) => {
            eprintln!("{error}");
            Err(())
        }
    }
}

fn origin_arg() -> clap::Arg {
    arg!(<ORIGIN> "Name of the zone").value_parser(clap::value_parser!(Name))
}

/// The `zone dnssec` command.
pub fn command() -> clap::Command {
    clap::Command::new("dnssec")
        .about("Sign zones with DNSSEC, and manage their keys")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            clap::Command::new("enable")
                .about("Sign a zone, or change how it is signed")
                .arg(origin_arg())
                .arg(arg!(--split "Make separate key signing and zone signing keys"))
                .arg(arg!(--nsec "Deny existence with NSEC (the default)").conflicts_with("nsec3"))
                .arg(arg!(--nsec3 "Deny existence with NSEC3"))
                .arg(arg!(--"opt-out" "Leave unsigned delegations out of the NSEC3 chain").requires("nsec3"))
                .arg(arg!(--"sig-validity" <DURATION> "How long signatures last [default: 14days]").value_parser(duration))
                .arg(arg!(--"resign-before" <DURATION> "Sign again this long before expiry [default: half the validity]").value_parser(duration)),
        )
        .subcommand(
            clap::Command::new("disable")
                .about("Remove a zone's signatures. Its keys are kept")
                .arg(origin_arg())
                .arg(arg!(--yes "The parent no longer publishes a DS record for this zone")),
        )
        .subcommand(clap::Command::new("sign").about("Sign a zone again now").arg(origin_arg()))
        .subcommand(
            clap::Command::new("status")
                .about("Show a zone's signing settings, keys and signature expiry")
                .arg(origin_arg()),
        )
        .subcommand(
            clap::Command::new("ds")
                .about("Print the DS, CDS and CDNSKEY records to give to the parent zone")
                .arg(origin_arg()),
        )
        .subcommand(
            clap::Command::new("key")
                .about("Manage a zone's signing keys")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    clap::Command::new("generate")
                        .about("Add an active key")
                        .arg(origin_arg())
                        .arg(
                            arg!(--role <ROLE> "What the key signs")
                                .value_parser(clap::builder::PossibleValuesParser::new([
                                    "csk", "ksk", "zsk",
                                ]))
                                .default_value("csk"),
                        ),
                )
                .subcommand(clap::Command::new("list").about("List the keys").arg(origin_arg()))
                .subcommand(
                    clap::Command::new("rollover")
                        .about("Begin replacing a key with a new one")
                        .arg(origin_arg())
                        .arg(
                            arg!(<ROLE> "Which key to replace")
                                .value_parser(clap::builder::PossibleValuesParser::new([
                                    "csk", "ksk", "zsk",
                                ])),
                        ),
                )
                .subcommand(
                    clap::Command::new("ds-published")
                        .about("Say that the parent publishes the DS of a new KSK or CSK, and no longer only the old one")
                        .arg(origin_arg())
                        .arg(arg!(<TAG> "Tag of the new key").value_parser(clap::value_parser!(u16)))
                        .arg(
                            arg!(--"ds-ttl" <DURATION> "How long the parent's old DS may be cached")
                                .value_parser(duration)
                                .default_value("2days"),
                        ),
                )
                .subcommand(
                    clap::Command::new("retire")
                        .about("Stop signing with a key")
                        .arg(origin_arg())
                        .arg(arg!(<TAG> "Key tag").value_parser(clap::value_parser!(u16)))
                        .arg(arg!(--yes "Retire it now, though validators may still need it")),
                ),
        )
}

/// Open the database, bringing its schema up to date.
pub async fn open(db: &Path) -> Result<rusqlite::Connection> {
    SqliteStore::new(rusqlite::Connection::open(db)?.into()).await?;
    Ok(rusqlite::Connection::open(db)?)
}

/// A signer using the master key in `path`.
pub fn signer(path: Option<&PathBuf>) -> Result<ZoneSigner> {
    let path = path.ok_or("this needs the master key: pass --master-key-file")?;
    Ok(ZoneSigner::new(Arc::new(MasterKey::from_file(path)?)))
}

/// The one zone called `name`.
fn find_zone(connection: &rusqlite::Connection, name: &Name) -> Result<ZoneID, SignError> {
    match ZonePersistence::new(connection).ids(name)?.as_slice() {
        [id] => Ok(*id),
        [] => Err(SignError::Refused(format!("there is no zone {name}"))),
        _ => Err(SignError::Refused(format!(
            "there is more than one zone {name}: load it again"
        ))),
    }
}

fn signed(name: &Name, report: &SignReport) {
    println!(
        "Zone '{name}' signed with serial {}; signatures expire {}",
        report.serial.get(),
        report.expires
    );
}

fn role_arg(text: &str) -> KeyRole {
    match text {
        "ksk" => KeyRole::KeySigning,
        "zsk" => KeyRole::ZoneSigning,
        _ => KeyRole::Combined,
    }
}

/// The keys a parent's DS may refer to.
fn entry_points(keys: &[StoredKey]) -> impl Iterator<Item = &StoredKey> {
    keys.iter()
        .filter(|key| key.role != KeyRole::ZoneSigning && key.state != KeyState::Retired)
}

fn role_name(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Combined => "csk",
        KeyRole::KeySigning => "ksk",
        KeyRole::ZoneSigning => "zsk",
    }
}

fn print_keys(keys: &[StoredKey]) {
    println!("Keys:");
    for key in keys {
        let mut line = format!(
            "  {:>5}  {}  algorithm {}  {}  created {}",
            key.key_tag,
            role_name(key.role),
            u8::from(key.algorithm),
            key.state,
            key.created_at
        );
        match (key.state, key.activate_at, key.retire_at, key.delete_at) {
            (KeyState::Published, Some(at), ..) => line.push_str(&format!("  signs from {at}")),
            (KeyState::Active, _, Some(at), _) => line.push_str(&format!("  retires {at}")),
            (KeyState::Retired, .., Some(at)) => line.push_str(&format!("  published until {at}")),
            _ => {}
        }
        println!("{line}");
    }
}

fn print_ds(name: &Name, keys: &[StoredKey]) -> Result {
    let mut any = false;
    // A key on its way out should not get a new DS.
    for key in entry_points(keys).filter(|key| key.retire_at.is_none()) {
        any = true;
        let public = key.public();
        let ds = DS::from_key(&public, name, DigestType::SHA256)?;
        let algorithm = ds.algorithm();
        let cds = CDS::new(
            ds.key_tag(),
            Some(algorithm),
            ds.digest_type(),
            ds.digest().to_vec(),
        );
        let cdnskey = CDNSKEY::new(
            true,
            true,
            false,
            Some(algorithm),
            public.public_bytes().to_vec(),
        );
        println!("{name} IN DS {cds}");
        println!("{name} IN CDS {cds}");
        println!("{name} IN CDNSKEY {cdnskey}");
    }
    if !any {
        return Err(format!("{name} has no key for a DS record to refer to").into());
    }
    Ok(())
}

/// Run a `zone dnssec` subcommand.
pub async fn run(db: &Path, master_key: Option<&PathBuf>, args: &ArgMatches) -> Result {
    let mut connection = open(db).await?;
    let now = Timestamp::now();
    let (command, matches) = args.subcommand().expect("a subcommand is required");

    if command == "key" {
        let (command, matches) = matches.subcommand().expect("a subcommand is required");
        let name: &Name = matches.get_one("ORIGIN").expect("ORIGIN is required");
        match command {
            "generate" => {
                let signer = signer(master_key)?;
                let role = role_arg(
                    matches
                        .get_one::<String>("role")
                        .expect("role has a default"),
                );
                let key = immediate(&mut connection, |tx| {
                    signer.generate_key(tx, find_zone(tx, name)?, role, now)
                })?;
                println!("Generated {} with tag {}", role_name(key.role), key.key_tag);
            }
            "list" => {
                let id = find_zone(&connection, name)?;
                print_keys(&DnsSecKeyStore::new(&connection).keys(id)?);
            }
            "rollover" => {
                let signer = signer(master_key)?;
                let role = role_arg(matches.get_one::<String>("ROLE").expect("ROLE is required"));
                let key = immediate(&mut connection, |tx| {
                    signer.start_rollover(tx, find_zone(tx, name)?, role, now)
                })?;
                let ready = key.activate_at.unwrap_or(now);
                if key.role == KeyRole::ZoneSigning {
                    println!(
                        "Published new zsk {}. The server signs with it from {ready}, \
                         and removes the old key later",
                        key.key_tag
                    );
                } else {
                    println!(
                        "New {} {} signs beside the old one. Wait until {ready}, when caches \
                         have it, then replace the DS at the parent with these:",
                        role_name(key.role),
                        key.key_tag
                    );
                    print_ds(name, std::slice::from_ref(&key))?;
                    println!(
                        "Once the parent serves the new DS, run:\n  \
                         walnut zone dnssec key ds-published {name} {}",
                        key.key_tag
                    );
                }
            }
            "ds-published" => {
                let tag = *matches.get_one::<u16>("TAG").expect("TAG is required");
                let ds_ttl = *matches
                    .get_one::<Duration>("ds-ttl")
                    .expect("ds-ttl has a default");
                let signer = signer(master_key)?;
                let retiring = immediate(&mut connection, |tx| {
                    signer.ds_published(tx, find_zone(tx, name)?, tag, ds_ttl, now)
                })?;
                for key in retiring {
                    println!(
                        "Key {} is removed from {}",
                        key.key_tag,
                        key.retire_at.unwrap_or(now)
                    );
                }
            }
            "retire" => {
                let tag = *matches.get_one::<u16>("TAG").expect("TAG is required");
                let yes = matches.get_flag("yes");
                let signer = signer(master_key)?;
                let key = immediate(&mut connection, |tx| {
                    let id = find_zone(tx, name)?;
                    let referred_to = entry_points(&DnsSecKeyStore::new(tx).keys(id)?)
                        .any(|key| key.key_tag == tag);
                    if referred_to && !yes {
                        return Err(SignError::Refused(
                            "a DS record may refer to this key, and resolvers would reject \
                             the zone. Use `key rollover` and `key ds-published`, or pass \
                             --yes if the parent already publishes another key's DS"
                                .into(),
                        ));
                    }
                    signer.retire_key(tx, id, tag, yes, now)
                })?;
                println!("Retired key {}", key.key_tag);
            }
            _ => unreachable!("a subcommand is required"),
        }
        return Ok(());
    }

    let name: &Name = matches.get_one("ORIGIN").expect("ORIGIN is required");
    match command {
        "enable" => {
            let signer = signer(master_key)?;
            let split = matches.get_flag("split");
            let report = immediate(&mut connection, |tx| {
                let id = find_zone(tx, name)?;
                // What is not mentioned stays as it was.
                let mut settings = DnsSecKeyStore::new(tx).settings(id)?.unwrap_or_default();
                if matches.get_flag("nsec") {
                    settings.nx_proof = NxProofKind::Nsec;
                }
                if matches.get_flag("nsec3") {
                    let mut kind = NxProofKind::nsec3();
                    if let NxProofKind::Nsec3 { opt_out, .. } = &mut kind {
                        *opt_out = matches.get_flag("opt-out");
                    }
                    settings.nx_proof = kind;
                }
                if let Some(&validity) = matches.get_one::<Duration>("sig-validity") {
                    settings.sig_validity = validity;
                    settings.resign_before = validity / 2;
                }
                if let Some(&before) = matches.get_one::<Duration>("resign-before") {
                    settings.resign_before = before;
                }
                signer.enable(tx, id, settings, split, now)
            })?;
            signed(name, &report);
            println!("Give the parent zone these records:");
            let id = find_zone(&connection, name)?;
            print_ds(name, &DnsSecKeyStore::new(&connection).keys(id)?)?;
        }
        "disable" => {
            if !matches.get_flag("yes") {
                return Err(
                    "resolvers will reject the zone while its parent publishes a DS record. \
                     Remove the DS, wait for it to expire from caches, then pass --yes"
                        .into(),
                );
            }
            immediate(&mut connection, |tx| {
                ZoneSigner::disable(tx, find_zone(tx, name)?)
            })?;
            println!("DNSSEC disabled for '{name}'");
        }
        "sign" => {
            let signer = signer(master_key)?;
            let report = immediate(&mut connection, |tx| {
                signer.sign(tx, find_zone(tx, name)?, now)
            })?
            .ok_or("DNSSEC is not enabled for this zone")?;
            signed(name, &report);
        }
        "status" => {
            let id = find_zone(&connection, name)?;
            let status = zone_status(&connection, id)?;
            let zone = ZonePersistence::new(&connection).get(id)?;
            println!("Zone: {}", zone.origin());
            println!("Serial: {}", status.serial.get());
            match &status.settings {
                Some(settings) if settings.enabled => {
                    let proof = match &settings.nx_proof {
                        NxProofKind::Nsec => "NSEC",
                        NxProofKind::Nsec3 { opt_out: true, .. } => "NSEC3 with opt-out",
                        NxProofKind::Nsec3 { .. } => "NSEC3",
                    };
                    println!("DNSSEC: enabled, {proof}");
                    println!(
                        "Signature validity: {}, signed again {} before expiry",
                        humantime::format_duration(settings.sig_validity),
                        humantime::format_duration(settings.resign_before)
                    );
                }
                _ => println!("DNSSEC: disabled"),
            }
            match status.expires {
                Some(expires) if expires <= now => println!("Signatures EXPIRED {expires}"),
                Some(expires) => println!("Signatures expire: {expires}"),
                None => println!("Signatures: none"),
            }
            print_keys(&status.keys);
        }
        "ds" => {
            let id = find_zone(&connection, name)?;
            print_ds(name, &DnsSecKeyStore::new(&connection).keys(id)?)?;
        }
        _ => unreachable!("a subcommand is required"),
    }
    Ok(())
}
