use std::{net::IpAddr, path::PathBuf, sync::Arc};

use chateau::{server::Server, services::SharedService};
use clap::arg;
use tracing_subscriber::EnvFilter;
use walnut_dns::{
    Catalog, SqliteStore,
    authority::AnyPolicy,
    client::channel::ChannelManager,
    database::{ConnectionManager, cache::SQLiteCache, delegation::SQLiteDelegationCache},
    error::HickoryError,
    messages::server::Decoded,
    recursor::{maintenance::spawn_cleanup, stack::RecursiveResolverConfiguration},
    server::{
        CatalogService, MessageMetadataLayer, ValidateLookupLayer, ValidateRequestLayer,
        recursion::{RecursionConfig, RecursionGateLayer, RecursiveFallbackLayer},
        stream::DnsOverStream,
        udp::{DnsOverUdp, UdpListener},
    },
    services::edns::EdnsLayer,
};
use walnut_proto::op::Message;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), ()> {
    tracing_subscriber::fmt()
        .compact()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let cmd = clap::Command::new("serve")
        .about("Run a DNS server")
        .arg(
            arg!(--db <DATABASE> "Path to an SQLite Walnut-DNS Database")
                .required(true)
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            arg!(--port <PORT> "Port to listen on")
                .value_parser(clap::value_parser!(u16))
                .default_value("8053"),
        )
        .arg(
            arg!(--address <ADDRESS> "Address to listen on")
                .value_parser(clap::value_parser!(IpAddr))
                .default_value("127.0.0.1"),
        )
        .arg(
            arg!(--"any-policy" <POLICY> "How to answer queries of type ANY (RFC 8482)")
                .value_parser(clap::builder::PossibleValuesParser::new(AnyPolicy::NAMES))
                .default_value("full"),
        )
        .arg(
            arg!(--recursive "Resolve names this server is not authoritative for, for permitted clients")
                .action(clap::ArgAction::SetTrue),
        )
        .arg(
            arg!(--"allow-recursion" <NETWORK> "A network whose clients may recurse, like 192.168.0.0/16. May be repeated. Default: loopback only")
                .requires("recursive")
                .action(clap::ArgAction::Append)
                .value_parser(clap::value_parser!(ipnet::IpNet)),
        )
        .arg(
            arg!(--cache <PATH> "SQLite file for the recursive caches. Default: in memory")
                .requires("recursive")
                .value_parser(clap::value_parser!(PathBuf)),
        );

    let args = cmd.get_matches();
    let db = args.get_one::<PathBuf>("db").expect("db is required");
    let address = args
        .get_one::<IpAddr>("address")
        .expect("address is required");
    let port = args.get_one::<u16>("port").expect("port is required");

    let any_policy: AnyPolicy = args
        .get_one::<String>("any-policy")
        .expect("any-policy has a default")
        .parse()
        .expect("any-policy was validated by clap");

    let recursion = args.get_flag("recursive").then(|| {
        let mut config = RecursionConfig::default();
        if let Some(networks) = args.get_many::<ipnet::IpNet>("allow-recursion") {
            config = RecursionConfig::deny_all();
            for network in networks {
                config = config.allow(*network);
            }
        }
        config
    });
    let cache = args.get_one::<PathBuf>("cache");

    if let Err(error) = server(*address, *port, db, any_policy, recursion, cache).await {
        eprintln!("{error}");
        Err(())
    } else {
        Ok(())
    }
}

async fn server(
    address: IpAddr,
    port: u16,
    db: &PathBuf,
    any_policy: AnyPolicy,
    recursion: Option<RecursionConfig>,
    cache: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let connection = rusqlite::Connection::open(db)?;
    let store = SqliteStore::new(connection.into()).await?;
    let catalog = Catalog::new(store).with_any_policy(any_policy);

    // Held until the server stops, so the cache cleanup runs as long as it does.
    let mut _cleanup = None;
    let catalog_svc: SharedService<Decoded<Message>, Message, HickoryError> = match recursion {
        None => SharedService::new(
            tower::ServiceBuilder::new()
                .map_request(|incoming: Decoded<Message>| incoming.into_inner())
                .layer(MessageMetadataLayer::new())
                .layer(EdnsLayer::new())
                .layer(ValidateRequestLayer::new())
                .layer(ValidateLookupLayer::new())
                .service(CatalogService::new(catalog)),
        ),
        Some(recursion) => {
            let cache_connection = match cache {
                Some(path) => rusqlite::Connection::open(path)?,
                None => rusqlite::Connection::open_in_memory()?,
            };
            let manager = ConnectionManager::from(cache_connection);
            let answers = Arc::new(SQLiteCache::new(manager.clone(), Default::default()).await?);
            let delegations =
                Arc::new(SQLiteDelegationCache::new(manager, Default::default()).await?);
            delegations.seed_roots(jiff::Timestamp::now()).await?;
            _cleanup = Some(spawn_cleanup(
                std::time::Duration::from_secs(300),
                answers.clone(),
                delegations.clone(),
            ));

            let resolver = RecursiveResolverConfiguration::default().build(
                ChannelManager::new(Default::default()),
                answers,
                delegations,
            );

            SharedService::new(
                tower::ServiceBuilder::new()
                    .layer(RecursionGateLayer::new(recursion.clone()))
                    .layer(MessageMetadataLayer::new())
                    .layer(EdnsLayer::new())
                    .layer(ValidateRequestLayer::new())
                    .layer(ValidateLookupLayer::new())
                    .layer(RecursiveFallbackLayer::new(resolver, recursion.timeout))
                    .service(CatalogService::new(catalog)),
            )
        }
    };

    // Bind both before serving, so a conflict on either fails startup.
    let udp_socket = tokio::net::UdpSocket::bind((address, port)).await?;
    let tcp_listener = tokio::net::TcpListener::bind((address, port)).await?;

    let udp = Server::builder()
        .with_shared_service(catalog_svc.clone())
        .with_acceptor(UdpListener::new(udp_socket.into()))
        .with_protocol(DnsOverUdp::new())
        .with_tokio()
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        });

    // TCP is required by RFC 7766: clients retry over TCP when a UDP response is truncated.
    let tcp = Server::builder()
        .with_shared_service(catalog_svc)
        .with_acceptor(tcp_listener)
        .with_protocol(DnsOverStream::tcp())
        .with_tokio()
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        });

    println!("Server started on {address}:{port} (udp, tcp)");
    tokio::try_join!(
        async { udp.await.map_err(Box::<dyn std::error::Error>::from) },
        async { tcp.await.map_err(Box::<dyn std::error::Error>::from) },
    )?;
    println!("...end");
    Ok(())
}
