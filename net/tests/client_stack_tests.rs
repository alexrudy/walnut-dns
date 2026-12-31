//! The client's layers are separable: an embedder can build a stack from
//! whichever pieces it wants, using only the public API, and leave any of them
//! out, including response validation.
//!
//! The server here answers every request with the right ID but the wrong
//! question. The transport can't tell (it matches on ID and address), so only
//! the validation layer notices.

use std::net::{IpAddr, SocketAddr};

use chateau::services::SharedService;
use tokio::net::UdpSocket;
use tower::ServiceBuilder;
use walnut_dns::client::channel::ChannelManager;
use walnut_dns::client::edns::EdnsRequestLayer;
use walnut_dns::client::endpoint::Endpoint;
use walnut_dns::client::exchange::{Exchange, FixedServers};
use walnut_dns::client::nameserver::{
    DispatchConfig, Dispatcher, Nameserver, NameserverConfig, NameserverRegistry, TransportConfig,
};
use walnut_dns::client::retry::{RetryConfig, RetryLayer};
use walnut_dns::client::validate::ResponseValidationLayer;
use walnut_dns::client::{Client, ClientConfiguration, DnsClientError};
use walnut_dns::messages::DnsRequestOptions;
use walnut_proto::op::{Message, MessageType, Query};
use walnut_proto::rr::{Name, RecordType};

/// A server which echoes each request as a response. With `swap_question`, the
/// question it echoes is a different name than the one asked.
async fn server(swap_question: bool) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut message = Message::from_vec(&buf[..n]).unwrap();
            message.metadata.message_type = MessageType::Response;
            if swap_question {
                message.queries[0].name = "somewhere.else.example.".parse().unwrap();
            }
            socket
                .send_to(&message.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    addr
}

fn query() -> Query {
    Query::query("www.example.com.".parse::<Name>().unwrap(), RecordType::A)
}

/// The dispatcher at the bottom of every custom stack below.
fn dispatcher(server: SocketAddr) -> Dispatcher {
    let channels = ChannelManager::default();
    let registry = NameserverRegistry::new(channels.clone());
    let mut nameserver = Nameserver::empty(server.ip());
    nameserver.push_channel(channels.connect(&Endpoint::udp(server)).unwrap());
    registry.insert(nameserver);
    Dispatcher::new(registry, DispatchConfig::default())
}

fn servers(server: SocketAddr) -> Vec<IpAddr> {
    vec![server.ip()]
}

/// The stack `Client::new` builds, for comparison.
fn default_client(server: SocketAddr) -> Client {
    let ns = NameserverConfig::single(server.ip(), TransportConfig::udp().with_port(server.port()));
    Client::new(ClientConfiguration::from(ns))
}

#[tokio::test]
async fn the_default_stack_rejects_a_response_to_another_question() {
    let server = server(true).await;
    let error = default_client(server)
        .lookup(query(), DnsRequestOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, DnsClientError::InvalidResponse(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_stack_without_validation_works() {
    let server = server(true).await;

    // Retry and EDNS, but no validation.
    let stack = ServiceBuilder::new()
        .layer(RetryLayer::new(RetryConfig::default()))
        .layer(EdnsRequestLayer::new())
        .service(Exchange::new(dispatcher(server)));
    let client = Client::from_service(SharedService::new(FixedServers::new(
        stack,
        servers(server),
    )));

    let response = client
        .lookup(query(), DnsRequestOptions::default())
        .await
        .expect("nothing in this stack checks the question");
    assert_eq!(
        response.queries[0].name,
        "somewhere.else.example.".parse::<Name>().unwrap()
    );
}

#[tokio::test]
async fn the_smallest_stack_works() {
    // No retry, no EDNS, no validation: just servers, exchange, dispatch.
    let server = server(false).await;
    let client = Client::from_service(SharedService::new(FixedServers::new(
        Exchange::new(dispatcher(server)),
        servers(server),
    )));

    let response = client
        .lookup(query(), DnsRequestOptions::default())
        .await
        .unwrap();
    assert_eq!(response.queries[0].name, query().name);
}

#[tokio::test]
async fn validation_is_one_layer_which_can_be_added_back() {
    let server = server(true).await;

    let stack = ServiceBuilder::new()
        .layer(RetryLayer::new(RetryConfig::default()))
        .layer(ResponseValidationLayer::new())
        .layer(EdnsRequestLayer::new())
        .service(Exchange::new(dispatcher(server)));
    let client = Client::from_service(SharedService::new(FixedServers::new(
        stack,
        servers(server),
    )));

    let error = client
        .lookup(query(), DnsRequestOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, DnsClientError::InvalidResponse(_)),
        "{error:?}"
    );
}
