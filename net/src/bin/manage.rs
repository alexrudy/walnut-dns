#![cfg(feature = "cli")]

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{ArgGroup, arg};
use tracing_subscriber::EnvFilter;
use walnut_dns::{
    SqliteStore, ZoneInfo,
    authority::Records,
    catalog::{CatalogManager as _, CatalogStore as _},
    client::channel::{ChannelManager, ChannelSettings},
    client::nameserver::{Nameserver, NameserverConfig, TransportConfig},
    notify::{NotifyConfig, NotifyManager},
};

use walnut_proto::rr::{DNSClass, Name, RecordSet, RecordType, Zone, ZoneType, zone::ZoneStatus};

fn main() -> ExitCode {
    match manage() {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn manage() -> Result<(), ()> {
    tracing_subscriber::fmt()
        .compact()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let mut app = clap::Command::new("walnut-dns")
        .about("Manage the walnut-dns database")
        .args([arg!(--db <PATH> "Path to the walnut DB")
            .required(true)
            .value_parser(clap::value_parser!(PathBuf))])
        .subcommand(
            clap::Command::new("load-zone")
                .about("Load a zone file into the walnut database")
                .arg(arg!(<ZONE> "Zone file to load").value_parser(clap::value_parser!(PathBuf)))
                .arg(
                    arg!(<ORIGIN> "DNS origin for zone file")
                        .value_parser(clap::value_parser!(Name)),
                )
                .arg(
                    arg!(--type <TYPE> "Whether the server is authoritative for the zone. Only primary and secondary zones are answered authoritatively (with the AA flag)")
                        .value_parser(clap::builder::PossibleValuesParser::new([
                            "primary",
                            "secondary",
                            "external",
                        ]))
                        .default_value("external"),
                ),
        )
        .subcommand(
            clap::Command::new("show")
                .about("Show a DNS Zone from the walnut database")
                .arg(
                    arg!(<ORIGIN> "DNS origin for zone file")
                        .value_parser(clap::value_parser!(Name)),
                ),
        )
        .subcommand(
            clap::Command::new("notify")
                .about("Notify a downstream DNS server about a given set of records")
                .arg(
                    arg!(<ORIGIN> "DNS origin for the zone for notification")
                        .value_parser(clap::value_parser!(Name)),
                )
                .arg(
                    arg!(<TYPE> "DNS record type to notify")
                        .value_parser(clap::value_parser!(RecordType)),
                )
                .arg(
                    arg!(--class [CLASS] "DNS Class for notification")
                        .value_parser(clap::value_parser!(DNSClass))
                        .default_value("IN"),
                )
                .arg(arg!(--empty "Send an empty notify with no records"))
                .next_help_heading("DNS Connection")
                .arg(
                    arg!(-b --bind <ADDR> "Bind address").value_parser(clap::value_parser!(IpAddr)),
                )
                .arg(
                    arg!(-s --server <SERVER> ... "DNS server to notify")
                        .value_parser(clap::value_parser!(IpAddr)),
                )
                .arg(
                    arg!(--timeout <SECONDS> "Connection timeout")
                        .value_parser(clap::value_parser!(u64))
                        .default_value("10"),
                )
                .arg(
                    arg!(--udp [port] "Use udp (and set port, default 53)")
                        .value_parser(clap::value_parser!(u16))
                        .default_value("53"),
                )
                .arg(
                    arg!(--tcp [port] "Use tcp (and set port, default 53)")
                        .value_parser(clap::value_parser!(u16))
                        .default_value("53"),
                )
                .arg(
                    clap::Arg::new("tls")
                        .long("tls")
                        .action(clap::ArgAction::Append)
                        .value_names(["NAME", "port"])
                        .num_args(1..=2)
                        .help("Use tls with server name (and port, default 853)"),
                )
                .arg(
                    clap::Arg::new("https")
                        .long("https")
                        .action(clap::ArgAction::Append)
                        .value_names(["NAME", "ENDPOINT", "port"])
                        .num_args(2..=3)
                        .help("Use https with server name, endpoint (and port, default 853)"),
                )
                .group(
                    ArgGroup::new("protocol")
                        .required(true)
                        .multiple(true)
                        .args(["udp", "tcp", "tls", "https"]),
                ),
        );

    let no_connections_error = app.error(
        clap::error::ErrorKind::MissingRequiredArgument,
        "No connections configured. Configure at least one connection",
    );
    let args = app.get_matches();
    let db: &PathBuf = args.get_one("db").expect("db is required");

    match args.subcommand() {
        Some(("load-zone", matches)) => {
            let zone_file = matches
                .get_one::<PathBuf>("ZONE")
                .expect("ZONE is required");
            let name = matches
                .get_one::<Name>("ORIGIN")
                .expect("ORIGIN is required");
            let zone_type = match matches
                .get_one::<String>("type")
                .expect("type has a default")
                .as_str()
            {
                "primary" => ZoneType::Primary,
                "secondary" => ZoneType::Secondary,
                _ => ZoneType::External,
            };
            match load_zone_to_db(db, zone_file, name, zone_type) {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("Error loading zone from {}:", zone_file.display());
                    eprintln!("{error}");
                    return Err(());
                }
            }
        }
        Some(("show", matches)) => {
            let name = matches
                .get_one::<Name>("ORIGIN")
                .expect("ORIGIN is required");
            match show_zone_from_db(db, name) {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("Error showing zone from {}:", name);
                    eprintln!("{error}");
                    return Err(());
                }
            }
        }
        Some(("notify", matches)) => {
            let name = matches
                .get_one::<Name>("ORIGIN")
                .expect("ORIGIN is required");
            let record_type = matches
                .get_one::<RecordType>("TYPE")
                .expect("TYPE is required");
            let class = matches
                .get_one::<DNSClass>("class")
                .expect("CLASS is required");
            let servers = matches
                .get_many::<IpAddr>("server")
                .expect("SERVER is required")
                .copied()
                .collect::<Vec<_>>();
            let bind = matches.get_one::<IpAddr>("bind").copied();

            let empty = matches.get_flag("empty");

            let connections = parse_protocol_matches(matches);
            let timeout = matches.get_one::<u64>("timeout").copied();

            if connections.is_empty() {
                eprintln!("{no_connections_error}");
                return Err(());
            }

            match notify_servers(
                db,
                name,
                record_type,
                class,
                empty,
                bind,
                &servers,
                connections,
                timeout,
            ) {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("Error notifying servers:");
                    eprintln!("{error}");
                    return Err(());
                }
            }
        }

        _ => unreachable!("clap crimes?"),
    }

    Ok(())
}

fn load_zone_to_db(
    db: &Path,
    zone_file: &Path,
    origin: &Name,
    zone_type: ZoneType,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let connection = rusqlite::Connection::open(db)?;
        let catalog = SqliteStore::new(connection.into()).await?;

        let mut zone = Zone::read_from_file(origin.clone(), zone_file, zone_type)?;
        zone.meta.status = ZoneStatus::Active;
        catalog.insert(&zone).await?;
        println!("Zone '{}' loaded successfully", zone.name());
        Ok(())
    })
}

fn parse_protocol_matches(matches: &clap::ArgMatches) -> Vec<TransportConfig> {
    let mut connections = Vec::new();

    fn simple_occurences(
        matches: &clap::ArgMatches,
        id: &str,
        transport: TransportConfig,
    ) -> Vec<TransportConfig> {
        let mut connections = Vec::new();
        if let Some(occurences) = matches.get_occurrences(id) {
            for mut occurence in occurences {
                let port = occurence.next().unwrap_or(&53);
                connections.push(transport.clone().with_port(*port));
            }
        }
        connections
    }

    connections.extend(simple_occurences(matches, "udp", TransportConfig::udp()));
    connections.extend(simple_occurences(matches, "tcp", TransportConfig::tcp()));

    #[allow(unused_variables)]
    if let Some(occurences) = matches.get_occurrences::<String>("tls") {
        #[cfg(feature = "tls")]
        {
            for occurence in occurences {
                let mut parts: Vec<_> = occurence.rev().collect();
                let Some(name) = parts.pop() else {
                    eprintln!("--tls missing server name");
                    continue;
                };

                let port = if let Some(port_raw) = parts.pop() {
                    match port_raw.parse::<u16>() {
                        Ok(port) => port,
                        Err(_) => {
                            eprintln!("--tls invalid port number: {}", port_raw);
                            continue;
                        }
                    }
                } else {
                    853
                };

                connections
                    .push(TransportConfig::tls(name.clone().into_boxed_str()).with_port(port));
            }
        }

        #[cfg(not(feature = "tls"))]
        {
            eprintln!("--tls feature not enabled");
        }
    }

    #[allow(unused_variables)]
    if let Some(occurences) = matches.get_occurrences::<String>("https") {
        #[cfg(all(feature = "h2", feature = "tls"))]
        {
            for occurence in occurences {
                let mut parts: Vec<_> = occurence.rev().collect();
                let Some(name) = parts.pop() else {
                    eprintln!("--https missing server name");
                    continue;
                };

                let Some(endpoint) = parts.pop() else {
                    eprintln!("--https missing server endpoint");
                    continue;
                };

                let port = if let Some(port_raw) = parts.pop() {
                    match port_raw.parse::<u16>() {
                        Ok(port) => port,
                        Err(_) => {
                            eprintln!("--https invalid port number: {}", port_raw);
                            continue;
                        }
                    }
                } else {
                    443
                };

                connections.push(
                    TransportConfig::https(
                        name.clone().into_boxed_str(),
                        endpoint.clone().into_boxed_str(),
                    )
                    .with_port(port),
                );
            }
        }
        #[cfg(not(all(feature = "h2", feature = "tls")))]
        {
            eprintln!("--https requires the h2 feature");
        }
    }

    connections
}

#[allow(clippy::too_many_arguments)]
fn notify_servers(
    db: &Path,
    origin: &Name,
    record_type: &RecordType,
    class: &DNSClass,
    empty: bool,
    bind: Option<IpAddr>,
    servers: &[IpAddr],
    connections: Vec<TransportConfig>,
    timeout: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(async {
        let connection = rusqlite::Connection::open(db)?;
        let catalog = SqliteStore::new(connection.into()).await?;

        let zones = catalog.find(&origin.clone()).await?;

        let Some(zone) = zones.and_then(|zones| zones.into_iter().find(|z| *z.name() == *origin))
        else {
            return Err(format!("Zone {origin} not found").into());
        };

        let channels = ChannelManager::new(
            ChannelSettings::default()
                .with_bind_address(bind)
                .with_idle_timeout(timeout.map(std::time::Duration::from_secs)),
        );
        let nameservers = servers
            .iter()
            .copied()
            .map(|address| {
                Nameserver::new(
                    &NameserverConfig::new(address, connections.clone(), Default::default()),
                    &channels,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut notify = NotifyManager::new(nameservers, NotifyConfig::default());

        if empty {
            notify
                .notify::<RecordSet>(
                    origin.clone(),
                    *class,
                    *record_type,
                    None,
                    Default::default(),
                )
                .await?;
        } else {
            for rrset in Records::records(&zone)
                .filter(|r| r.record_type() == *record_type && r.dns_class() == *class)
            {
                println!(
                    "Notify {} {} {}",
                    rrset.record_type(),
                    rrset.dns_class(),
                    rrset.name()
                );
                notify
                    .notify(
                        origin.clone(),
                        *class,
                        *record_type,
                        Some(rrset.clone()),
                        Default::default(),
                    )
                    .await?;
            }
        }

        Ok(())
    })
}

fn show_zone_from_db(db: &Path, zone: &Name) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let connection = rusqlite::Connection::open(db)?;
        let catalog = SqliteStore::new(connection.into()).await?;

        let zones = catalog.find(&zone.clone()).await?;

        let Some(zone) = zones.and_then(|zones| zones.into_iter().find(|z| *z.name() == *zone))
        else {
            return Err(format!("Zone {zone} not found").into());
        };

        println!("Zone: {}", zone.origin());
        for rrset in Records::records(&zone) {
            for record in rrset.records(false) {
                println!(
                    "{} {} {}: {}",
                    record.record_type(),
                    record.dns_class(),
                    record.name(),
                    record.rdata()
                );
            }
        }

        Ok(())
    })
}
