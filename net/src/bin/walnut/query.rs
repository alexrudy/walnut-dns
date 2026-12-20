use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::arg;
use jiff::Timestamp;
use tracing::trace;
use walnut_dns::client::ClientConfiguration;
use walnut_dns::client::nameserver::{HealthConfig, NameserverConfig, TransportConfig};
use walnut_dns::database::cache::SQLiteCache;
use walnut_dns::messages::DnsRequestOptions;
use walnut_proto::op::{Message, Query};
use walnut_proto::rr::{Record, RecordType};

/// The `query` command: look up a name using the configured resolvers.
pub fn command() -> clap::Command {
    clap::Command::new("query")
        .about("Look up a DNS name, and show the response")
        .arg(
            arg!(--db <DATABASE> "Path to SQLite Database for cache")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            arg!(--cfg <PATH> "DNS Configuration file to use")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            arg!(-s --server <ADDR> "Ask this one server (IP, or IP:port) instead of using a configuration file")
                .value_parser(parse_server)
                .conflicts_with("cfg"),
        )
        .arg(
            arg!(--timeout <SECONDS> "Give up after this long (default: the configuration's, or 15 with --server, as a server may be resolving from the root)")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(arg!(--"no-recurse" "Clear the recursion-desired flag (a server should not recurse for this)"))
        .arg(arg!(<QUERY> "DNS Name to query"))
        .arg(
            arg!([TYPE] "DNS record type to query")
                .value_parser(clap::value_parser!(RecordType))
                .default_value("A"),
        )
}

/// A server address: `192.0.2.1`, `192.0.2.1:8053` or `[2001:db8::1]:8053`. The port defaults to 53.
fn parse_server(value: &str) -> Result<SocketAddr, String> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    value
        .parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 53))
        .map_err(|_| format!("`{value}` is not an IP address, or an IP address and port"))
}

/// Run the `query` command.
pub fn run(args: &clap::ArgMatches) -> Result<(), ()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| eprintln!("{error}"))?;
    runtime.block_on(query(args))
}

async fn query(args: &clap::ArgMatches) -> Result<(), ()> {
    let configuration = match args.get_one::<SocketAddr>("server") {
        Some(server) => Source::Server(*server),
        None => Source::File(
            args.get_one::<PathBuf>("cfg")
                .cloned()
                .unwrap_or("walnut.toml".into()),
        ),
    };

    let query = args.get_one::<String>("QUERY").expect("query is required");
    let record_type = args
        .get_one::<RecordType>("TYPE")
        .expect("type is required");

    let mut options = DnsRequestOptions::default();
    options.recursion_desired = !args.get_flag("no-recurse");

    let cache = if let Some(database) = args.get_one::<PathBuf>("db") {
        let connection = rusqlite::Connection::open(database).expect("unable to open db");
        Some(
            SQLiteCache::new(connection.into(), Default::default())
                .await
                .unwrap(),
        )
    } else {
        None
    };

    if let Err(error) = lookup(
        configuration,
        query,
        *record_type,
        options,
        args.get_one::<u64>("timeout").copied(),
        cache,
    )
    .await
    {
        eprintln!("{error}");
        Err(())
    } else {
        Ok(())
    }
}

/// Where the nameservers to ask come from.
enum Source {
    File(PathBuf),
    Server(SocketAddr),
}

impl Source {
    /// The client configuration, with `timeout` seconds as the longest to wait if given.
    ///
    /// A single server is expected to be a recursive one, which may take a while to answer
    /// from a cold cache, so each try waits as long as the whole request may.
    async fn load(
        &self,
        timeout: Option<u64>,
    ) -> Result<ClientConfiguration, Box<dyn std::error::Error>> {
        match self {
            Source::File(path) => {
                let config = read_configuration(path).await?;
                Ok(match timeout {
                    Some(seconds) => config.with_timeout(Duration::from_secs(seconds)),
                    None => config,
                })
            }
            Source::Server(address) => {
                let timeout = Duration::from_secs(timeout.unwrap_or(15));
                let nameserver = NameserverConfig::new(
                    address.ip(),
                    vec![
                        TransportConfig::udp().with_port(address.port()),
                        TransportConfig::tcp().with_port(address.port()),
                    ],
                    Default::default(),
                )
                .with_health(HealthConfig::default().with_request_timeout(timeout));
                Ok(ClientConfiguration::from(nameserver).with_timeout(timeout))
            }
        }
    }
}

async fn read_configuration(
    path: &Path,
) -> Result<ClientConfiguration, Box<dyn std::error::Error>> {
    let config_file: Vec<u8> = tokio::fs::read(path).await?;
    Ok(toml_edit::de::from_slice(&config_file)?)
}

async fn lookup(
    source: Source,
    query: &str,
    record: RecordType,
    options: DnsRequestOptions,
    timeout: Option<u64>,
    cache: Option<SQLiteCache>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = source.load(timeout).await?;

    let mut client = walnut_dns::client::Client::new(config);
    if let Some(cache) = &cache {
        client = client.with_cache(cache.clone());
    }
    trace!("client constructed");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let query = Query::query(query.parse()?, record);
    trace!("client send request");
    let started = Instant::now();
    let response = client.lookup(query, options).await?;
    let elapsed = started.elapsed();

    response.queries.iter().for_each(|query| {
        println!(
            "Query: {} {} {}",
            query.name(),
            query.query_class(),
            query.query_type()
        );
    });
    println!("Status: {}", status(&response, elapsed));

    print_section("Answers", &response.answers);
    print_section("Authority", &response.authorities);

    if let Some(cache) = cache {
        cache.cleanup(Timestamp::now()).await?;
    }

    Ok(())
}

/// The response code, header flags and time taken: `NoError (aa rd ra, 2 ms)`.
fn status(response: &Message, elapsed: Duration) -> String {
    let metadata = &response.metadata;
    let flags: Vec<&str> = [
        (metadata.authoritative, "aa"),
        (metadata.truncation, "tc"),
        (metadata.recursion_desired, "rd"),
        (metadata.recursion_available, "ra"),
        (metadata.authentic_data, "ad"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect();

    format!(
        "{:?} ({}, {} ms)",
        metadata.response_code,
        flags.join(" "),
        elapsed.as_millis()
    )
}

fn print_section(title: &str, records: &[Record]) {
    if records.is_empty() {
        return;
    }
    println!("{title}:");
    for record in records {
        println!(
            "{} {} {} {}",
            record.name(),
            record.ttl(),
            record.record_type(),
            record.data()
        );
    }
}
