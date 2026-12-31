use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use chateau::services::SharedService;
use pin_project::pin_project;
use serde::Deserialize;
use tower::ServiceExt;
use walnut_proto::op::{Message, OpCode, Query};
use walnut_proto::rr::{DNSClass, Name, RecordType};

use crate::cache::{DnsCache, DnsCacheService};
use crate::messages::{DnsRequest, DnsRequestOptions, DnsResponse};
use walnut_proto::rr::RecordSet;

use self::case::{CaseConfig, CaseRandomization};
use self::channel::{BindSettings, ChannelManager, ChannelSettings};
use self::edns::{DEFAULT_MAX_PAYLOAD, EdnsRequest};
pub use self::error::DnsClientError;
use self::exchange::{Exchange, FixedServers};
#[cfg(feature = "h2")]
pub use self::http::{DnsOverHttp, DnsOverHttpLayer, DnsOverHttpsFuture};
pub use self::messages::{DnsRequestLayer, DnsRequestMiddleware, ResponseAdapter};
use self::nameserver::{
    DispatchConfig, Dispatcher, Nameserver, NameserverConfig, NameserverRegistry,
};
use self::retry::{Retry, RetryConfig};
pub use self::udp::{
    DnsUdpConnection, DnsUdpConnectionConfiguration, DnsUdpProtocol, DnsUdpTransport,
};
use self::validate::ResponseValidation;

pub mod bailiwick;
pub mod case;
pub mod channel;
pub mod edns;
pub mod endpoint;
mod error;
pub mod exchange;
#[cfg(any(feature = "h2-ring", feature = "h2-aws-lc"))]
mod http;
mod messages;
pub mod nameserver;
pub mod retry;
mod udp;
pub mod validate;

pub(crate) type DnsService =
    chateau::services::SharedService<DnsRequest, DnsResponse, DnsClientError>;

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfiguration {
    /// UDP payload size to advertise with EDNS.
    #[serde(default = "default_max_payload_len")]
    max_payload_len: u16,
    nameserver: Vec<NameserverConfig>,
    #[serde(default, alias = "pool")]
    dispatch: DispatchConfig,
    /// Attempts and deadline for each request.
    #[serde(default)]
    retry: RetryConfig,
    /// What to do when a response doesn't preserve a randomized query name.
    #[serde(default)]
    case: CaseConfig,
    #[serde(default)]
    bind: BindSettings,
}

fn default_max_payload_len() -> u16 {
    DEFAULT_MAX_PAYLOAD
}

impl ClientConfiguration {
    /// Set the longest a whole request, with all its retries, may take.
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.retry.timeout = timeout;
        self
    }
}

impl From<NameserverConfig> for ClientConfiguration {
    fn from(config: NameserverConfig) -> Self {
        ClientConfiguration {
            nameserver: vec![config],
            ..Default::default()
        }
    }
}

impl Default for ClientConfiguration {
    fn default() -> Self {
        ClientConfiguration {
            max_payload_len: DEFAULT_MAX_PAYLOAD,
            nameserver: Vec::new(),
            dispatch: DispatchConfig::default(),
            retry: RetryConfig::default(),
            case: CaseConfig::default(),
            bind: BindSettings::default(),
        }
    }
}

/// A DNS Client
#[derive(Debug, Clone)]
pub struct Client {
    inner: DnsService,
}

impl Client {
    /// Build a client from configuration.
    ///
    /// # Panics
    /// If the configuration cannot be built, see [`Client::try_new`].
    pub fn new(configuration: ClientConfiguration) -> Client {
        Self::try_new(configuration).expect("invalid client configuration")
    }

    /// Build a client from configuration.
    pub fn try_new(configuration: ClientConfiguration) -> Result<Client, DnsClientError> {
        Self::with_channels(
            configuration,
            ChannelManager::new(ChannelSettings::default()),
        )
    }

    /// Build a client from configuration, using `channels` to connect to nameservers.
    ///
    /// The bind address in the configuration is applied on top of the settings of `channels`.
    pub fn with_channels(
        configuration: ClientConfiguration,
        channels: ChannelManager,
    ) -> Result<Client, DnsClientError> {
        let channels = if configuration.bind.is_empty() {
            channels
        } else {
            ChannelManager::new(channels.settings().clone().with_bind(configuration.bind))
        };
        let registry = NameserverRegistry::new(channels.clone());
        let mut addresses = Vec::with_capacity(configuration.nameserver.len());
        for ns in &configuration.nameserver {
            if registry.contains(ns.address) {
                return Err(DnsClientError::Unavailable(format!(
                    "nameserver {} is configured more than once",
                    ns.address
                )));
            }
            registry.insert(Nameserver::new(ns, &channels)?);
            addresses.push(ns.address);
        }
        // DnsRequest ─ FixedServers ─▶ ExchangeRequest ─ Retry ─ Case ─ Validate ─ Edns ─ Exchange ─▶ Dispatcher
        let svc = FixedServers::new(
            Retry::new(
                CaseRandomization::new(
                    ResponseValidation::new(EdnsRequest::new(
                        Exchange::new(Dispatcher::new(registry, configuration.dispatch)),
                        configuration.max_payload_len,
                    )),
                    configuration.case,
                ),
                configuration.retry,
            ),
            addresses,
        );
        Ok(Client {
            inner: SharedService::new(svc),
        })
    }

    /// Returns a new client with the given cache enabled.
    pub fn with_cache<C>(self, cache: C) -> Self
    where
        C: DnsCache + Clone + Send + Sync + 'static,
    {
        Self {
            inner: SharedService::new(DnsCacheService::new(self.inner, cache)),
        }
    }

    /// Build a client from an existing DNS service.
    /// Build a client from a service, used as is.
    ///
    /// The service is responsible for everything it needs, including EDNS:
    /// add an [`EdnsRequest`](self::edns::EdnsRequest) layer to advertise a payload size.
    pub fn from_service(service: DnsService) -> Self {
        Self { inner: service }
    }

    /// Send a message, with options. We assume that the options have already been applied to the message.
    pub fn send(&self, message: Message, options: DnsRequestOptions) -> ClientResponseFuture {
        let request = DnsRequest::new(message, options);
        ClientResponseFuture(self.inner.clone().oneshot(request))
    }

    #[tracing::instrument(skip_all, fields(dns.label=%query.name, dns.type=%query.query_type, dns.id=tracing::field::Empty))]
    pub fn lookup(&self, query: Query, options: DnsRequestOptions) -> ClientResponseFuture {
        use rand::prelude::*;

        let mut rng = rand::rng();
        let mut message = Message::query();
        message.metadata.id = rng.random();
        tracing::Span::current().record("dns.id", tracing::field::display(message.metadata.id));

        message.add_query(query);
        message.metadata.recursion_desired = options.recursion_desired;

        let request = DnsRequest::new(message, options);
        ClientResponseFuture(self.inner.clone().oneshot(request))
    }

    pub fn notify<R>(
        &self,
        name: Name,
        query_class: DNSClass,
        query_type: RecordType,
        rrset: Option<R>,
        options: DnsRequestOptions,
    ) -> ClientResponseFuture
    where
        R: Into<RecordSet>,
    {
        use rand::prelude::*;

        // build the message
        let mut rng = rand::rng();
        let mut message = Message::query();
        message.metadata.id = rng.random();
        // 3.3. NOTIFY is similar to QUERY in that it has a request message with
        // the header QR flag "clear" and a response message with QR "set".  The
        // response message contains no useful information, but its reception by
        // the Primary is an indication that the Secondary has received the NOTIFY
        // and that the Primary Zone Server can remove the Secondary from any retry queue for
        // this NOTIFY event.
        message.metadata.op_code = OpCode::Notify;

        // add the query
        let mut query: Query = Query::new();
        query
            .set_name(name)
            .set_query_class(query_class)
            .set_query_type(query_type);
        message.add_query(query);

        // add the notify message, see https://tools.ietf.org/html/rfc1996, section 3.7
        if let Some(rrset) = rrset {
            message.add_answers(rrset.into());
        }

        let request = DnsRequest::new(message, options);
        ClientResponseFuture(self.inner.clone().oneshot(request))
    }
}

#[pin_project]
pub struct ClientResponseFuture(#[pin] tower::util::Oneshot<DnsService, DnsRequest>);

impl fmt::Debug for ClientResponseFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientResponseFuture").finish()
    }
}

impl Future for ClientResponseFuture {
    type Output = Result<DnsResponse, DnsClientError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.project().0.poll(cx)
    }
}

#[derive(Debug, Clone)]
pub struct QuickClient(pub Client);

impl From<Client> for QuickClient {
    fn from(client: Client) -> Self {
        Self(client)
    }
}

impl QuickClient {
    pub async fn query(
        &self,
        name: Name,
        query_class: DNSClass,
        query_type: RecordType,
    ) -> Result<DnsResponse, DnsClientError> {
        let mut query = Query::query(name, query_type);
        query.set_query_class(query_class);
        self.0.lookup(query, Default::default()).await
    }
}
