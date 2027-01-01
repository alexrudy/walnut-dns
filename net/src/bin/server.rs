//! `walnut-server`: serve the zones in a walnut database, and optionally recurse.
//!
//! Everything is set in a TOML file, `walnut-server.toml` unless `--cfg` names another.
//! Sockets passed by systemd are served in place of the configured address.
//! SIGHUP reads the DoT certificate and key again. DoH is served without TLS, for a
//! reverse proxy to sit in front of.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use chateau::{server::Server, services::SharedService};
use clap::{FromArgMatches as _, Subcommand as _, arg};
use service_config::{ConfigCommand, Loaded};
use tower::Layer as _;
use tracing_subscriber::EnvFilter;
use walnut_dns::{
    Catalog, SqliteStore,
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

type BoxError = Box<dyn std::error::Error>;
type DnsService = SharedService<Decoded<Message>, Message, HickoryError>;
type ServerFuture = Pin<Box<dyn Future<Output = Result<(), BoxError>>>>;

use crate::{
    config::{Config, LimitsSection},
    limits::{LimitedAcceptor, Limits, OverLimit, RateLimit, RecursionLimit},
    sockets::Sockets,
};

#[path = "server/config.rs"]
mod config;
#[path = "server/doh.rs"]
mod doh;
#[path = "server/limits.rs"]
mod limits;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
#[path = "server/signing.rs"]
mod signing;
#[path = "server/sockets.rs"]
mod sockets;
#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
#[path = "server/tls.rs"]
mod tls;

fn main() -> ExitCode {
    // With RUST_LOG unset, a server should still say what it is doing.
    tracing_subscriber::fmt()
        .compact()
        .with_ansi(use_colour())
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("warn,walnut_dns=info,walnut_server=info")),
        )
        .init();

    let args = clap::Command::new("walnut-server")
        .about("Run a DNS server")
        .arg(
            arg!(--cfg <PATH> "Server configuration file")
                .value_parser(clap::value_parser!(PathBuf))
                .default_value("walnut-server.toml"),
        )
        .subcommand(ConfigCommand::augment_subcommands(
            clap::Command::new("config").about("Inspect the configuration"),
        ))
        .get_matches();
    let path = args.get_one::<PathBuf>("cfg").expect("cfg has a default");

    if let Some(("config", args)) = args.subcommand() {
        let command = ConfigCommand::from_arg_matches(args).unwrap_or_else(|error| error.exit());
        return command.run(path, Config::load).unwrap_or_else(|error| {
            eprintln!("{error}");
            ExitCode::FAILURE
        });
    }

    // Before the runtime starts: this changes the environment, which is only safe
    // while there is a single thread.
    let inherited = Sockets::inherited();

    match run(path, inherited) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn run(
    path: &Path,
    inherited: std::io::Result<Option<Sockets>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let inherited =
        inherited.map_err(|error| format!("could not use the sockets from systemd: {error}"))?;
    let Loaded { config, unknown } = Config::load(path)?;
    unknown.warn();

    if let Some(address) = config.metrics_address {
        install_metrics(address)
            .map_err(|error| format!("could not serve metrics on {address}: {error}"))?;
        tracing::info!(%address, "serving metrics");
    }

    server(config, inherited).await
}

/// Apply what the configuration says about each TCP or DoT connection.
fn stream_protocol<IO>(
    protocol: DnsOverStream<IO>,
    limits: &LimitsSection,
    idle_timeout: Duration,
) -> DnsOverStream<IO> {
    let protocol = protocol.with_idle_timeout(idle_timeout);
    match limits.pipelined_queries {
        Some(limit) => protocol.with_max_pipelined(limit),
        None => protocol,
    }
}

/// Serve Prometheus metrics, with buckets suited to what walnut-dns measures.
fn install_metrics(address: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
    use walnut_dns::telemetry::{self, COUNT_BUCKETS, SECONDS_BUCKETS};

    let mut builder = PrometheusBuilder::new()
        .with_http_listener(address)
        .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), SECONDS_BUCKETS)?;
    for name in [
        telemetry::RESOLUTION_QUERIES,
        telemetry::RESOLUTION_REFERRALS,
        telemetry::EXCHANGE_TRIES,
    ] {
        builder = builder.set_buckets_for_metric(Matcher::Full(name.into()), COUNT_BUCKETS)?;
    }
    builder.install()?;
    telemetry::describe();
    Ok(())
}

async fn server(
    config: Config,
    inherited: Option<Sockets>,
) -> Result<(), Box<dyn std::error::Error>> {
    let connection = rusqlite::Connection::open(&config.database)?;
    let store = SqliteStore::new(connection.into()).await?;
    // Held until the server stops, as the schedule runs as long as it does.
    let _signing = start_signing(&config, &store).await?;
    let catalog = Catalog::new(store).with_any_policy(config.any_policy);

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
    let certificate = config
        .dot
        .as_ref()
        .map(|dot| tls::Certificate::load(&dot.certificate, &dot.key))
        .transpose()?;

    // Handled even with nothing to reload, as SIGHUP would otherwise stop the server.
    #[cfg(unix)]
    {
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
        let certificate = certificate.clone();
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
                if let Some(certificate) = &certificate {
                    match certificate.reload() {
                        Ok(()) => tracing::info!("reloaded the TLS certificate"),
                        Err(error) => {
                            tracing::warn!(%error, "keeping the old TLS certificate")
                        }
                    }
                    continue;
                }
                tracing::info!("nothing to reload on SIGHUP");
            }
        });
    }

    // Held until the server stops, so the cache cleanup runs as long as it does.
    let mut _cleanup = None;
    let limits = Limits::new(&config.limits);
    tokio::spawn(limits.clone().forget_idle_clients());

    // DoH has its own, as a client the proxy does not name must never recurse.
    let (catalog_svc, doh_svc): (DnsService, DnsService) = match config.recursion {
        None => {
            let service = SharedService::new(
                tower::ServiceBuilder::new()
                    .map_request(|incoming: Decoded<Message>| incoming.into_inner())
                    .layer(MessageMetadataLayer::new())
                    .layer(EdnsLayer::new())
                    .layer(ValidateRequestLayer::new())
                    .layer(ValidateLookupLayer::new())
                    .service(CatalogService::new(catalog)),
            );
            (service.clone(), service)
        }
        Some(section) => {
            let recursion = section.policy();
            let cache = section.cache;
            tracing::info!(
                allow = ?recursion.allow.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                allow_unknown_peer = recursion.allow_unknown_peer,
                timeout = ?recursion.timeout,
                cache = ?cache,
                "recursion enabled"
            );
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

            let inner = SharedService::new(
                tower::ServiceBuilder::new()
                    .layer(MessageMetadataLayer::new())
                    .layer(EdnsLayer::new())
                    .layer(ValidateRequestLayer::new())
                    .layer(ValidateLookupLayer::new())
                    .layer(RecursiveFallbackLayer::new(
                        RecursionLimit::new(resolver, config.limits.recursions.map(Into::into)),
                        recursion.timeout,
                    ))
                    .service(CatalogService::new(catalog)),
            );
            let gate = |policy: RecursionConfig| {
                SharedService::new(RecursionGateLayer::new(policy).layer(inner.clone()))
            };
            let proxied = RecursionConfig {
                allow_unknown_peer: false,
                ..recursion.clone()
            };
            (gate(recursion), gate(proxied))
        }
    };

    let sockets = match inherited {
        Some(sockets) => {
            let dot_listen = config.dot.as_ref().and_then(|dot| dot.listen);
            let doh_listen = config.doh.as_ref().and_then(|doh| doh.listen);
            for listen in [config.listen, dot_listen, doh_listen]
                .into_iter()
                .flatten()
            {
                tracing::warn!(%listen, "ignoring `listen`: serving the sockets from systemd");
            }
            // Never serve a socket meant for TLS in the clear, or leave DoT silently off.
            match (&config.dot, sockets.dot.is_empty()) {
                (Some(_), true) => {
                    return Err("`[dot]` is set, but systemd passed no socket named `dot`".into());
                }
                (None, false) => {
                    return Err("systemd passed a `dot` socket, but there is no `[dot]`".into());
                }
                _ => {}
            }
            match (&config.doh, sockets.doh.is_empty()) {
                (Some(_), true) => {
                    return Err("`[doh]` is set, but systemd passed no socket named `doh`".into());
                }
                (None, false) => {
                    return Err("systemd passed a `doh` socket, but there is no `[doh]`".into());
                }
                _ => {}
            }
            sockets
        }
        None => Sockets::bind(
            config.listen.unwrap_or_else(config::default_listen),
            config
                .dot
                .as_ref()
                .map(|dot| dot.listen.unwrap_or_else(config::default_dot_listen)),
            config
                .doh
                .as_ref()
                .map(|doh| doh.listen.unwrap_or_else(config::default_doh_listen)),
        )?,
    };

    let mut servers: Vec<ServerFuture> = Vec::new();
    let mut listening = Vec::new();

    let limited =
        |over| SharedService::new(RateLimit::new(catalog_svc.clone(), limits.clone(), over));

    for socket in sockets.udp {
        listening.push(format!("{} (udp)", socket.local_addr()?));
        let udp = Server::builder()
            .with_shared_service(limited(OverLimit::Udp))
            .with_acceptor(UdpListener::new(
                tokio::net::UdpSocket::from_std(socket)?.into(),
            ))
            .with_protocol(DnsOverUdp::new())
            .with_tokio()
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            });
        servers.push(Box::pin(async { udp.await.map_err(BoxError::from) }));
    }

    // TCP is required by RFC 7766: clients retry over TCP when a UDP response is truncated.
    for listener in sockets.tcp {
        listening.push(format!("{} (tcp)", listener.local_addr()?));
        let tcp = Server::builder()
            .with_shared_service(limited(OverLimit::Refuse("tcp")))
            .with_acceptor(LimitedAcceptor::new(
                tokio::net::TcpListener::from_std(listener)?,
                limits.clone(),
                "tcp",
            ))
            .with_protocol(stream_protocol(
                DnsOverStream::tcp(),
                &config.limits,
                config.idle_timeout,
            ))
            .with_tokio()
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            });
        servers.push(Box::pin(async { tcp.await.map_err(BoxError::from) }));
    }

    if config.dot.is_some() {
        #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
        if let Some(certificate) = certificate {
            let tls_config = Arc::new(tls::server_config(certificate)?);
            for listener in sockets.dot {
                listening.push(format!("{} (dot)", listener.local_addr()?));
                let acceptor = chateau::server::conn::tls::TlsAcceptor::new(
                    tls_config.clone(),
                    LimitedAcceptor::new(
                        tokio::net::TcpListener::from_std(listener)?,
                        limits.clone(),
                        "tls",
                    ),
                );
                let server = Server::builder()
                    .with_shared_service(limited(OverLimit::Refuse("tls")))
                    .with_acceptor(acceptor)
                    .with_protocol(stream_protocol(
                        DnsOverStream::tls(),
                        &config.limits,
                        config.idle_timeout,
                    ))
                    .with_tokio()
                    .with_graceful_shutdown(async {
                        let _ = tokio::signal::ctrl_c().await;
                    });
                servers.push(Box::pin(async { server.await.map_err(BoxError::from) }));
            }
        }
        #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc")))]
        {
            return Err("`[dot]` needs a build with the `tls-ring` or `tls-aws-lc` feature".into());
        }
    }

    if let Some(section) = config.doh {
        let settings = Arc::new(doh::Settings {
            path: section.path,
            trusted_proxies: section.trusted_proxies,
            idle_timeout: config.idle_timeout,
            limits: limits.clone(),
        });
        for listener in sockets.doh {
            listening.push(format!("{} (doh)", listener.describe()?));
            let serving = doh::serve(listener, doh_svc.clone(), settings.clone(), async {
                let _ = tokio::signal::ctrl_c().await;
            });
            servers.push(Box::pin(async { serving.await.map_err(BoxError::from) }));
        }
    }

    println!("Server started on {}", listening.join(", "));
    futures::future::try_join_all(servers).await?;
    println!("...end");
    Ok(())
}

/// Start signing zones on schedule, if there is a `[dnssec]` table.
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
async fn start_signing(
    config: &Config,
    store: &SqliteStore,
) -> Result<Option<signing::Schedule>, Box<dyn std::error::Error>> {
    use walnut_dns::database::{DnsSecKeyStore, MAX_RESIGN_INTERVAL};

    let Some(section) = &config.dnssec else {
        let connection = store.connection().await?;
        let signed = DnsSecKeyStore::new(&connection).enabled_zones()?.len();
        if signed > 0 {
            tracing::warn!(
                zones = signed,
                "there are signed zones but no [dnssec] table: their signatures will expire"
            );
        }
        return Ok(None);
    };

    if section.interval.is_zero() || section.interval > MAX_RESIGN_INTERVAL {
        return Err("the [dnssec] interval must be more than nothing, and at most an hour".into());
    }
    let schedule = signing::start(&config.database, &section.master_key_file, section.interval);
    Ok(Some(schedule.await?))
}

#[cfg(not(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs")))]
async fn start_signing(
    config: &Config,
    _store: &SqliteStore,
) -> Result<Option<()>, Box<dyn std::error::Error>> {
    match config.dnssec {
        Some(_) => Err("this server was built without DNSSEC support".into()),
        None => Ok(None),
    }
}

/// Colour the log only for a person at a terminal: not in a file or a pipe, and not when
/// `NO_COLOR` asks for none (<https://no-color.org>).
fn use_colour() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}
