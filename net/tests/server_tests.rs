use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(feature = "tls")]
use std::path::Path;
use std::str::FromStr;
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::Duration;
// use std::time::Duration;

use chateau::server::Server;
#[cfg(feature = "tls")]
use chateau::server::conn::tls::TlsAcceptor;
#[cfg(feature = "tls")]
use chateau::services::SharedService;
#[cfg(feature = "tls")]
use walnut_dns::tls::default_provider;
use walnut_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use walnut_proto::rr::rdata::{A, OPT};
use walnut_proto::rr::{DNSClass, Name, RData, RecordType};

#[cfg(feature = "tls")]
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{self, PemObject},
    },
    server::ResolvesServerCert,
    sign::{CertifiedKey, SingleCertAndKey},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;
#[cfg(feature = "tls")]
use walnut_dns::client::DnsRequestMiddleware;
#[cfg(feature = "tls")]
use walnut_dns::client::channel::{ChannelManager, ChannelSettings};
#[cfg(feature = "tls")]
use walnut_dns::client::endpoint::{Endpoint, TlsAuth};
#[cfg(feature = "tls")]
use walnut_dns::client::nameserver::Nameserver;
use walnut_dns::client::nameserver::{NameserverConfig, TransportConfig};
use walnut_dns::client::{Client, ClientConfiguration};
use walnut_dns::messages::server::Decoded;
use walnut_dns::server::stream::DnsOverStream;
use walnut_dns::server::udp::{DnsOverUdp, UdpListener};
use walnut_dns::server::{
    CatalogService, MessageMetadataLayer, ValidateLookupLayer, ValidateRequestLayer,
};
use walnut_dns::{Catalog, SqliteStore};
use walnut_proto::rr::{Record, Zone};

mod support;
use support::examples::create_example;
use support::subscribe;
use walnut_dns::ZoneInfo as _;

#[tokio::test]
#[allow(clippy::uninlined_format_args)]
async fn test_server_www_udp() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = tokio::time::timeout(Duration::from_secs(5), UdpSocket::bind(&addr))
        .await
        .expect("bind timeout")
        .unwrap();

    let ipaddr = udp_socket.local_addr().unwrap();
    println!("udp_socket on port: {}", ipaddr);
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_udp(udp_socket, shutdown));
    let client = tokio::spawn(client_thread_www(lazy_udp_client(ipaddr)));

    let client_result = tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("client timeout");
    assert!(client_result.is_ok(), "client failed: {:?}", client_result);
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .unwrap();
}

#[tokio::test]
#[allow(clippy::uninlined_format_args)]
async fn test_server_www_tcp() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let tcp_listener = TcpListener::bind(&addr).await.unwrap();

    let ipaddr = tcp_listener.local_addr().unwrap();
    println!("tcp_listener on port: {}", ipaddr);
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_tcp(tcp_listener, shutdown));
    let client = tokio::spawn(client_thread_www(lazy_tcp_client(ipaddr)));

    let client_result = client.await;
    assert!(client_result.is_ok(), "client failed: {:?}", client_result);
    tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_server_unknown_type() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = UdpSocket::bind(&addr).await.unwrap();

    let ipaddr = udp_socket.local_addr().unwrap();
    println!("udp_socket on port: {ipaddr}");
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_udp(udp_socket, shutdown));
    let client = lazy_udp_client(ipaddr).await;

    let client_result = client
        .lookup(
            Query::query(
                Name::from_str("www.example.com.").unwrap(),
                RecordType::Unknown(65535),
            ),
            Default::default(),
        )
        .await
        .expect("query failed for unknown");

    assert_eq!(client_result.response_code, ResponseCode::NoError);
    assert_eq!(
        client_result.queries.first().unwrap().query_type(),
        RecordType::Unknown(65535)
    );
    assert!(client_result.answers.is_empty());
    assert!(!client_result.authorities.is_empty());
    // SOA should be the first record in the response
    assert_eq!(
        client_result
            .authorities
            .first()
            .expect("no SOA present")
            .record_type(),
        RecordType::SOA
    );

    tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_server_form_error_on_multiple_queries() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = UdpSocket::bind(&addr).await.unwrap();

    let ipaddr = udp_socket.local_addr().unwrap();
    println!("udp_socket on port: {ipaddr}");
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_udp(udp_socket, shutdown));
    let client = lazy_udp_client(ipaddr).await;

    // build the message
    let query_a = Query::query(Name::from_str("www.example.com.").unwrap(), RecordType::A);
    let query_aaaa = Query::query(
        Name::from_str("www.example.com.").unwrap(),
        RecordType::AAAA,
    );
    let mut message: Message = Message::query();
    message.metadata.op_code = OpCode::Query;
    message.metadata.message_type = MessageType::Query;
    message.metadata.recursion_desired = true;
    message.add_query(query_a).add_query(query_aaaa);

    let client_result = client
        .send(message, Default::default())
        .await
        .expect("query failed");

    assert_eq!(client_result.response_code, ResponseCode::FormErr);

    tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_server_no_response_on_response() {
    use walnut_dns::error::HickoryError;

    subscribe();

    // A message whose header marks it as a response rather than a query. Per RFC 1035 a server must
    // never reply to a response, to avoid infinite packet loops between servers.
    //
    // We drive the catalog service directly instead of going over a socket: "the server sends
    // nothing back" cannot be observed with a request/response client, which would simply wait for
    // a reply that never arrives. At the service level the refusal surfaces as an error, which is
    // what the server's connection loop then swallows without emitting a response.
    let catalog = new_catalog().await;

    let svc = tower::ServiceBuilder::new()
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let query_a = Query::query(Name::from_str("www.example.com.").unwrap(), RecordType::A);
    let mut message = Message::query();
    message.metadata.message_type = MessageType::Response;
    message.metadata.op_code = OpCode::Query;
    message.add_query(query_a);

    let result = svc.oneshot(message).await;

    assert!(
        matches!(result, Err(HickoryError::ResponseAsRequest)),
        "server must not produce a response for a response message, got: {result:?}"
    );
}

/// A query for www.example.com. A records, used as a known-good request in tests.
fn www_query() -> Message {
    let mut message = Message::query();
    message.metadata.op_code = OpCode::Query;
    message.metadata.message_type = MessageType::Query;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_str("www.example.com.").unwrap(),
        RecordType::A,
    ));
    message
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_server_survives_malformed_udp_packet() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let udp_socket = UdpSocket::bind(&addr).await.unwrap();
    let ipaddr = udp_socket.local_addr().unwrap();
    let (tx, shutdown) = oneshot::channel();
    let server = tokio::spawn(server_thread_udp(udp_socket, shutdown));

    // Too short to hold a DNS header, so the server can't even read the message id.
    let junk = UdpSocket::bind(&addr).await.unwrap();
    junk.send_to(b"junk", ipaddr).await.unwrap();

    let client = tokio::spawn(client_thread_www(lazy_udp_client(ipaddr)));
    let client_result = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .expect("server stopped answering after a malformed packet");
    assert!(client_result.is_ok(), "client failed: {client_result:?}");

    tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_server_survives_malformed_tcp_message() {
    subscribe();

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let tcp_listener = TcpListener::bind(&addr).await.unwrap();
    let ipaddr = tcp_listener.local_addr().unwrap();
    let (tx, shutdown) = oneshot::channel();
    let server = tokio::spawn(server_thread_tcp(tcp_listener, shutdown));

    // A length-delimited message whose 4-byte body is too short to hold a header. The stream
    // framing can't recover from a decode error, so the server closes this connection without
    // answering, but it must not hang or answer with garbage.
    let mut stream = TcpStream::connect(ipaddr).await.unwrap();
    stream.write_all(&[0, 4]).await.unwrap();
    stream.write_all(b"junk").await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut received))
        .await
        .expect("server neither answered nor closed the connection")
        .unwrap();
    assert!(received.is_empty(), "unexpected reply: {received:?}");

    // The server keeps answering on a new connection.
    let query = www_query().to_vec().unwrap();
    let mut stream = TcpStream::connect(ipaddr).await.unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&query).await.unwrap();

    let mut length = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut length))
        .await
        .expect("server stopped answering after a malformed message")
        .unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).await.unwrap();

    let response = Message::from_vec(&body).unwrap();
    assert_eq!(response.metadata.id, query_id(&query));
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());

    tx.send(()).unwrap();
    server.await.unwrap();
}

fn query_id(encoded: &[u8]) -> u16 {
    u16::from_be_bytes([encoded[0], encoded[1]])
}

/// Every opcode other than Query must be answered NOTIMP (not treated as a lookup), with the
/// request's ID, opcode, RD and CD echoed back.
#[tokio::test]
async fn test_server_unsupported_opcodes_notimp() {
    subscribe();

    for op_code in [OpCode::Update, OpCode::Notify, OpCode::Status] {
        let catalog = new_catalog().await;
        let svc = tower::ServiceBuilder::new()
            .layer(MessageMetadataLayer::new())
            .layer(ValidateRequestLayer::new())
            .layer(ValidateLookupLayer::new())
            .service(CatalogService::new(catalog));

        let mut message = Message::query();
        message.metadata.id = 0x1234;
        message.metadata.op_code = op_code;
        message.metadata.recursion_desired = true;
        message.metadata.checking_disabled = true;
        message.add_query(Query::query(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::A,
        ));

        let response = svc.oneshot(message).await.expect("must produce a response");

        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NotImp,
            "{op_code}"
        );
        assert_eq!(response.metadata.op_code, op_code);
        assert_eq!(response.metadata.id, 0x1234);
        assert_eq!(response.metadata.message_type, MessageType::Response);
        assert!(response.metadata.recursion_desired);
        assert!(response.metadata.checking_disabled);
        assert!(!response.metadata.recursion_available);
        assert!(response.answers.is_empty());
        assert_eq!(response.queries.len(), 1, "question must be echoed");
    }
}

/// Plain queries still work through the full stack, and get RD echoed.
#[tokio::test]
async fn test_server_query_echoes_request_flags() {
    subscribe();

    let catalog = new_catalog().await;
    let svc = tower::ServiceBuilder::new()
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    for rd in [true, false] {
        let mut message = Message::query();
        message.metadata.id = 7;
        message.metadata.recursion_desired = rd;
        message.add_query(Query::query(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::A,
        ));

        let response = svc.clone().oneshot(message).await.unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.metadata.recursion_desired, rd);
        assert!(!response.answers.is_empty());
    }
}

#[allow(unused)]
fn read_file(path: &str) -> Vec<u8> {
    use std::fs::File;
    use std::io::Read;

    let mut bytes = vec![];

    let mut file = File::open(path).unwrap_or_else(|_| panic!("failed to open file: {path}"));
    file.read_to_end(&mut bytes)
        .unwrap_or_else(|_| panic!("failed to read file: {path}"));
    bytes
}

#[tokio::test]
#[cfg(feature = "tls")]
async fn test_server_www_tls() {
    use std::env;

    subscribe();

    let dns_name = "ns.example.com.";

    let server_path = Path::new(env!("CARGO_MANIFEST_PATH")).parent().unwrap();
    println!("using server src path: {}", server_path.display());

    let ca = read_certs(server_path.join("tests/test-data/ca.pem")).unwrap();
    let cert_chain = read_certs(server_path.join("tests/test-data/cert.pem")).unwrap();

    let key = PrivateKeyDer::from_pem_file(server_path.join("tests/test-data/cert.key")).unwrap();

    let certified_key = CertifiedKey::from_der(cert_chain, key, &default_provider()).unwrap();
    let server_cert_resolver = SingleCertAndKey::from(certified_key);

    // Server address
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let tcp_listener = TcpListener::bind(&addr).await.unwrap();

    let ipaddr = tcp_listener.local_addr().unwrap();
    println!("tcp_listener on port: {ipaddr}");
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_tls(
        tcp_listener,
        shutdown,
        Arc::new(server_cert_resolver),
    ));

    let client = tokio::spawn(client_thread_www(lazy_tls_client(
        ipaddr,
        dns_name.to_string(),
        ca,
    )));

    let client_result = client.await;

    assert!(client_result.is_ok(), "client failed: {client_result:?}");
    tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
#[cfg(all(feature = "h2", feature = "tls"))]
async fn test_server_www_https() {
    use std::env;

    subscribe();

    let dns_name = "ns.example.com.";

    let server_path = Path::new(env!("CARGO_MANIFEST_PATH")).parent().unwrap();
    println!("using server src path: {}", server_path.display());

    let ca = read_certs(server_path.join("tests/test-data/ca.pem")).unwrap();
    let cert_chain = read_certs(server_path.join("tests/test-data/cert.pem")).unwrap();

    let key = PrivateKeyDer::from_pem_file(server_path.join("tests/test-data/cert.key")).unwrap();

    let certified_key = CertifiedKey::from_der(cert_chain, key, &default_provider()).unwrap();
    let server_cert_resolver = SingleCertAndKey::from(certified_key);

    // Server address
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let tcp_listener = TcpListener::bind(&addr).await.unwrap();

    let ipaddr = tcp_listener.local_addr().unwrap();
    println!("tcp_listener on port: {ipaddr}");
    let (tx, shutdown) = oneshot::channel();

    let server = tokio::spawn(server_thread_https(
        tcp_listener,
        shutdown,
        Arc::new(server_cert_resolver),
    ));

    let client = tokio::spawn(client_thread_www(lazy_https_client(
        ipaddr,
        dns_name.to_string(),
        ca,
    )));

    let client_result = client.await;

    assert!(client_result.is_ok(), "client failed: {client_result:?}");
    tx.send(()).unwrap();
    server.await.unwrap();
}

async fn lazy_udp_client(addr: SocketAddr) -> Client {
    let conn_config = TransportConfig::udp().with_port(addr.port());
    let ns = NameserverConfig::single(addr.ip(), conn_config);
    let cfg = ClientConfiguration::from(ns);

    Client::new(cfg)
}

async fn lazy_tcp_client(addr: SocketAddr) -> Client {
    let conn_config = TransportConfig::tcp().with_port(addr.port());
    let ns = NameserverConfig::single(addr.ip(), conn_config);
    let cfg = ClientConfiguration::from(ns);

    Client::new(cfg)
}

#[cfg(feature = "tls")]
fn read_certs(cert_path: impl AsRef<Path>) -> Result<Vec<CertificateDer<'static>>, pem::Error> {
    CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()
}

#[cfg(feature = "tls")]
async fn lazy_tls_client(
    ipaddr: SocketAddr,
    dns_name: String,
    cert_chain: Vec<CertificateDer<'static>>,
) -> Client {
    let mut root_store = RootCertStore::empty();
    let (_, ignored) = root_store.add_parsable_certificates(cert_chain);
    assert_eq!(ignored, 0, "bad certificate!");

    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let channels = ChannelManager::new(ChannelSettings::default().with_tls(Arc::new(config)));
    let conn = channels
        .connect(&Endpoint::tls(ipaddr, TlsAuth::Verify(dns_name.into())))
        .unwrap();

    let mut ns = Nameserver::empty(ipaddr.ip());
    ns.push_channel(conn);

    let svc = SharedService::new(DnsRequestMiddleware::<_, Message>::new(ns));

    Client::from_service(svc)
}

#[cfg(all(feature = "h2", feature = "tls"))]
async fn lazy_https_client(
    ipaddr: SocketAddr,
    dns_name: String,
    cert_chain: Vec<CertificateDer<'static>>,
) -> Client {
    let mut root_store = RootCertStore::empty();
    let (_, ignored) = root_store.add_parsable_certificates(cert_chain);
    assert_eq!(ignored, 0, "bad certificate!");

    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let channels = ChannelManager::new(ChannelSettings::default().with_tls(Arc::new(config)));
    let conn = channels
        .connect(&Endpoint::https(
            ipaddr,
            TlsAuth::Verify(dns_name.into()),
            "/dns-query",
        ))
        .unwrap();

    let mut ns = Nameserver::empty(ipaddr.ip());
    ns.push_channel(conn);

    let svc = SharedService::new(DnsRequestMiddleware::<_, Message>::new(ns));

    Client::from_service(svc)
}

async fn client_thread_www(future: impl Future<Output = Client>) {
    let name = Name::from_str("www.example.com.").unwrap();

    let client = future.await;
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        client.lookup(
            Query::query(name.clone(), RecordType::A),
            Default::default(),
        ),
    )
    .await
    .expect("timeout querying")
    .expect("error querying");

    assert_eq!(
        response.response_code,
        ResponseCode::NoError,
        "got an error: {:?}",
        response.response_code
    );
    assert!(response.authoritative);

    let record = &response.answers[0];
    assert_eq!(record.name(), &name);
    assert_eq!(record.record_type(), RecordType::A);
    assert_eq!(record.dns_class(), DNSClass::IN);

    if let RData::A(address) = *record.data() {
        assert_eq!(address, A::new(93, 184, 215, 14))
    } else {
        panic!();
    }
}

async fn new_catalog() -> Catalog<Zone> {
    let example = create_example();
    let origin = example.origin().clone();

    let catalog = Catalog::new(SqliteStore::new_in_memory().await.unwrap());

    catalog.upsert(origin, vec![example]).await.unwrap();
    catalog
}

async fn server_thread_udp(udp_socket: UdpSocket, shutdown: oneshot::Receiver<()>) {
    let catalog = new_catalog().await;
    let catalog_svc = tower::ServiceBuilder::new()
        .map_request(|incoming: Decoded<Message>| incoming.into_inner())
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let server = Server::builder()
        .with_shared_service(catalog_svc)
        .with_tokio()
        .with_acceptor(UdpListener::new(udp_socket.into()))
        .with_protocol(DnsOverUdp::new())
        .with_graceful_shutdown(async move {
            let _ = shutdown.await;
        });

    server.await.unwrap();
}

#[allow(unused)]
async fn server_thread_tcp(tcp_listener: TcpListener, shutdown: oneshot::Receiver<()>) {
    let catalog = new_catalog().await;
    let catalog_svc = tower::ServiceBuilder::new()
        .map_request(|incoming: Decoded<Message>| incoming.into_inner())
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let server = Server::builder()
        .with_shared_service(catalog_svc)
        .with_tokio()
        .with_protocol(DnsOverStream::tcp())
        .with_acceptor(tcp_listener)
        .with_graceful_shutdown(async move {
            let _ = shutdown.await;
        });
    server.await.unwrap();
}

#[cfg(feature = "tls")]
async fn server_thread_tls(
    tls_listener: TcpListener,
    shutdown: oneshot::Receiver<()>,
    cert_chain: Arc<dyn ResolvesServerCert>,
) {
    let catalog = new_catalog().await;
    let catalog_svc = tower::ServiceBuilder::new()
        .map_request(|incoming: Decoded<Message>| incoming.into_inner())
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let mut tls_config = ServerConfig::builder_with_provider(default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(cert_chain);
    tls_config.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = TlsAcceptor::new(Arc::new(tls_config), tls_listener);

    Server::builder()
        .with_acceptor(acceptor)
        .with_shared_service(catalog_svc)
        .with_tokio()
        .with_protocol(DnsOverStream::tls())
        .with_graceful_shutdown(async move {
            shutdown.await.ok();
        })
        .await
        .unwrap();
}

#[cfg(all(feature = "h2", feature = "tls"))]
async fn server_thread_https(
    listener: TcpListener,
    shutdown: oneshot::Receiver<()>,
    cert_chain: Arc<dyn ResolvesServerCert>,
) {
    use hyperdriver::server::ServerProtocolExt as _;
    use walnut_dns::{messages::server::Decoded, services::http::DnsOverHttpLayer};

    let catalog = new_catalog().await;
    let catalog_svc = tower::ServiceBuilder::new()
        .map_request(|incoming: Decoded<Message>| incoming.into_inner())
        .layer(MessageMetadataLayer::new())
        .layer(ValidateRequestLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let mut tls_config = ServerConfig::builder_with_provider(default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(cert_chain);
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    tracing::info!("Starting server thread");
    hyperdriver::Server::builder::<http::Request<hyperdriver::Body>>()
        .with_acceptor(
            hyperdriver::server::conn::Acceptor::new(listener).with_tls(tls_config.into()),
        )
        .with_http2()
        .with_tokio()
        .with_shared_service(
            tower::ServiceBuilder::new()
                .layer(tower_http::trace::TraceLayer::new_for_http())
                .layer(DnsOverHttpLayer::new())
                .service(catalog_svc),
        )
        .with_graceful_shutdown(async move {
            shutdown.await.ok();
            tracing::info!("Shutdown server started")
        })
        .await
        .unwrap();
    tracing::info!("Server thread done");
}

/// This test checks the behavior of the server when it receives a query with too many OPT RRs.
///
/// RFC 6891 section 6.1.1 says that "If a query message with more than one OPT RR is received, a
/// FORMERR (RCODE=1) MUST be returned."
#[tokio::test]
async fn edns_multiple_opt_rr() {
    subscribe();

    let udp_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let local_addr = udp_socket.local_addr().unwrap();
    let (tx, shutdown) = oneshot::channel();
    let server = tokio::spawn(server_thread_udp(udp_socket, shutdown));

    let mut message = Message::query();
    message.add_query(Query::query(Name::root(), RecordType::NS));
    message.add_additional(Record::from_rdata(
        Name::root(),
        0.into(),
        RData::OPT(OPT::new(vec![])),
    ));
    message.add_additional(Record::from_rdata(
        Name::root(),
        0.into(),
        RData::OPT(OPT::new(vec![])),
    ));
    let message_bytes = message.to_vec().unwrap();

    // We cannot use UdpClientStream, because it tries to parse the request message. This would fail
    // because of the duplicate OPT records.
    let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client_socket
        .send_to(&message_bytes, local_addr)
        .await
        .unwrap();
    let mut response_buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        client_socket.recv_buf_from(&mut response_buf),
    )
    .await
    .unwrap()
    .unwrap();
    let response = Message::from_vec(&response_buf).unwrap();

    assert_eq!(message.id, response.id);
    assert_eq!(response.response_code, ResponseCode::FormErr);

    tx.send(()).unwrap();
    server.await.unwrap();
}
