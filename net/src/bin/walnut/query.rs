use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::arg;
use jiff::Timestamp;
use tracing::trace;
use walnut_dns::client::ClientConfiguration;
use walnut_dns::database::cache::SQLiteCache;
use walnut_dns::messages::DnsRequestOptions;
use walnut_proto::{op::Query, rr::RecordType};

/// The `query` command: look up a name using the configured resolvers.
pub fn command() -> clap::Command {
    clap::Command::new("query")
        .about("Look up a DNS name through the configured nameservers")
        .arg(
            arg!(--db <DATABASE> "Path to SQLite Database for cache")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            arg!(--cfg <PATH> "DNS Configuration file to use")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(arg!(<QUERY> "DNS Name to query"))
        .arg(
            arg!([TYPE] "DNS record type to query")
                .value_parser(clap::value_parser!(RecordType))
                .default_value("A"),
        )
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
    let config_path = args
        .get_one::<PathBuf>("cfg")
        .cloned()
        .unwrap_or("walnut.toml".into());

    let query = args.get_one::<String>("QUERY").expect("query is required");
    let record_type = args
        .get_one::<RecordType>("TYPE")
        .expect("type is required");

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

    if let Err(error) = lookup(&config_path, query, *record_type, cache).await {
        eprintln!("{error}");
        Err(())
    } else {
        Ok(())
    }
}

async fn lookup(
    config: &Path,
    query: &str,
    record: RecordType,
    cache: Option<SQLiteCache>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config_file: Vec<u8> = tokio::fs::read(config).await?;
    let config: ClientConfiguration = toml_edit::de::from_slice(&config_file)?;

    let mut client = walnut_dns::client::Client::new(config);
    if let Some(cache) = &cache {
        client = client.with_cache(cache.clone());
    }
    trace!("client constructed");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let query = Query::query(query.parse()?, record);
    trace!("client send request");
    let response = client.lookup(query, DnsRequestOptions::default()).await?;

    response.queries.iter().for_each(|query| {
        println!(
            "Query: {} {} {}",
            query.name(),
            query.query_class(),
            query.query_type()
        );
    });

    if !response.answers.is_empty() {
        println!("Answers:");
    }
    response.answers.iter().for_each(|answer| {
        println!(
            "{} {} {}",
            answer.name(),
            answer.record_type(),
            answer.data()
        )
    });

    if let Some(cache) = cache {
        cache.cleanup(Timestamp::now()).await?;
    }

    Ok(())
}
