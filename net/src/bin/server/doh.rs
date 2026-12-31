//! DNS over HTTP, without TLS, for a reverse proxy to sit in front of.

use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use ipnet::IpNet;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    task::JoinSet,
};
use tower::ServiceExt as _;
use walnut_dns::{
    error::HickoryError,
    messages::server::Decoded,
    services::http::{ClientAddress, DnsBody, DnsOverHttp, MAX_MESSAGE_SIZE},
};
use walnut_proto::op::Message;

use crate::limits::{ConnectionPermit, Limits};

/// How long requests in progress have to finish when the server stops.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

/// How long an idle connection has to close politely before it is dropped.
const IDLE_GRACE: Duration = Duration::from_secs(1);

/// A non-blocking listener for DoH.
#[derive(Debug)]
pub(crate) enum DohListener {
    Tcp(std::net::TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

impl DohListener {
    /// Where this listens, for the log.
    pub(crate) fn describe(&self) -> io::Result<String> {
        Ok(match self {
            DohListener::Tcp(listener) => listener.local_addr()?.to_string(),
            #[cfg(unix)]
            DohListener::Unix(listener) => match listener.local_addr()?.as_pathname() {
                Some(path) => path.display().to_string(),
                None => "unix socket".into(),
            },
        })
    }
}

/// What is the same for every request.
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) path: String,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) idle_timeout: Duration,
    pub(crate) limits: Arc<Limits>,
}

impl Settings {
    fn trusts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.trusted_proxies.iter().any(|net| net.contains(&ip))
    }

    /// Who a request is from, according to the proxy which sent it. `None` when that
    /// cannot be relied on: such a client is never allowed to recurse.
    ///
    /// `peer` is the other end of the connection, and is `None` on a Unix socket.
    /// Each proxy appends the address it heard from to `X-Forwarded-For`, so the
    /// client is the last entry which is not a trusted proxy. Anything before that
    /// was sent by the client, and could say anything.
    fn client(&self, peer: Option<IpAddr>, headers: &http::HeaderMap) -> Option<IpAddr> {
        if peer.is_some_and(|peer| !self.trusts(peer)) {
            return None;
        }
        let values: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .map(|value| value.to_str().unwrap_or("unreadable"))
            .collect();
        for entry in values.iter().rev().flat_map(|value| value.rsplit(',')) {
            let ip: IpAddr = entry.trim().parse().ok()?;
            if !self.trusts(ip) {
                return Some(ip);
            }
        }
        None
    }
}

async fn respond<S>(
    dns: S,
    settings: &Settings,
    peer: Option<IpAddr>,
    request: Request<Incoming>,
) -> Response<DnsBody>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let status = |code: StatusCode| {
        let mut response = Response::new(DnsBody::empty());
        *response.status_mut() = code;
        response
    };
    if request.uri().path() != settings.path {
        return status(StatusCode::NOT_FOUND);
    }

    let client = settings.client(peer, request.headers());
    if !settings.limits.allow_query(client, "https") {
        return status(StatusCode::TOO_MANY_REQUESTS);
    }
    // Read the body here, with a time limit which does not cover resolving.
    let (mut parts, body) = request.into_parts();
    let body = Limited::new(body, MAX_MESSAGE_SIZE).collect();
    let body: Bytes = match tokio::time::timeout(settings.idle_timeout, body).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(error)) if error.is::<LengthLimitError>() => {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(Err(_)) => return status(StatusCode::BAD_REQUEST),
        Err(_) => return status(StatusCode::REQUEST_TIMEOUT),
    };
    parts
        .extensions
        .insert(ClientAddress(client.map(|ip| SocketAddr::new(ip, 0))));

    let request = Request::from_parts(parts, Full::new(body));
    match DnsOverHttp::new(dns).oneshot(request).await {
        Ok(response) => response,
        Err(error) => {
            tracing::debug!(%error, "request ended without a response");
            status(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Counts a request as in progress for as long as it is held.
struct InProgress(Arc<watch::Sender<usize>>);

impl InProgress {
    fn new(count: Arc<watch::Sender<usize>>) -> Self {
        count.send_modify(|count| *count += 1);
        Self(count)
    }
}

impl Drop for InProgress {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// Serve one connection, over HTTP/1.1 or cleartext HTTP/2, until the client leaves,
/// it has had no request in progress for the idle timeout, or the server stops.
async fn connection<IO, S>(
    stream: IO,
    peer: Option<IpAddr>,
    dns: S,
    settings: Arc<Settings>,
    mut stop: watch::Receiver<bool>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let count = Arc::new(watch::Sender::new(0));
    let mut in_progress = count.subscribe();
    let idle_timeout = settings.idle_timeout;
    let service = hyper::service::service_fn(move |request| {
        let guard = InProgress::new(count.clone());
        let dns = dns.clone();
        let settings = settings.clone();
        async move {
            let response = respond(dns, &settings, peer, request).await;
            drop(guard);
            Ok::<_, Infallible>(response)
        }
    });

    let builder = auto::Builder::new(TokioExecutor::new());
    let serving = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(serving);

    let grace = loop {
        let idle = *in_progress.borrow_and_update() == 0;
        tokio::select! {
            result = serving.as_mut() => {
                if let Err(error) = result {
                    tracing::debug!(%error, "DoH connection failed");
                }
                return;
            }
            // Start the idle time again.
            Ok(()) = in_progress.changed() => {}
            () = tokio::time::sleep(idle_timeout), if idle => break IDLE_GRACE,
            _ = stop.wait_for(|stop| *stop) => break SHUTDOWN_GRACE,
        }
    };
    serving.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(grace, serving).await;
}

/// Run a connection, keeping its place within the limits until it ends.
async fn holding(permit: ConnectionPermit, connection: impl Future<Output = ()>) {
    connection.await;
    drop(permit);
}

/// Accept connections until `shutdown` resolves, then wait for them to finish.
pub(crate) async fn serve<S>(
    listener: DohListener,
    dns: S,
    settings: Arc<Settings>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    enum Listener {
        Tcp(tokio::net::TcpListener),
        #[cfg(unix)]
        Unix(tokio::net::UnixListener),
    }
    let listener = match listener {
        DohListener::Tcp(listener) => Listener::Tcp(tokio::net::TcpListener::from_std(listener)?),
        #[cfg(unix)]
        DohListener::Unix(listener) => {
            Listener::Unix(tokio::net::UnixListener::from_std(listener)?)
        }
    };

    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        let accept = async {
            match &listener {
                Listener::Tcp(listener) => {
                    let (stream, peer) = listener.accept().await?;
                    // A trusted proxy stands for many clients.
                    let client = Some(peer.ip()).filter(|ip| !settings.trusts(*ip));
                    let Some(permit) = settings.limits.connect(client, "https") else {
                        return Ok(());
                    };
                    connections.spawn(holding(
                        permit,
                        connection(
                            stream,
                            Some(peer.ip()),
                            dns.clone(),
                            settings.clone(),
                            stopped.clone(),
                        ),
                    ));
                }
                #[cfg(unix)]
                Listener::Unix(listener) => {
                    let (stream, _) = listener.accept().await?;
                    let Some(permit) = settings.limits.connect(None, "https") else {
                        return Ok(());
                    };
                    connections.spawn(holding(
                        permit,
                        connection(stream, None, dns.clone(), settings.clone(), stopped.clone()),
                    ));
                }
            }
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            () = &mut shutdown => break,
            result = accept => {
                if let Err(error) = result {
                    // Usually too many open files, which passes.
                    tracing::warn!(%error, "could not accept a DoH connection");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        // Forget the connections which have finished.
        while connections.try_join_next().is_some() {}
    }

    drop(listener);
    stop.send_replace(true);
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(peer: Option<&str>, forwarded: &[&str]) -> Option<IpAddr> {
        let settings = Settings {
            path: "/dns-query".into(),
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            idle_timeout: Duration::from_secs(10),
            limits: Limits::new(&Default::default()),
        };
        let mut headers = http::HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        settings.client(peer.map(|ip| ip.parse().unwrap()), &headers)
    }

    fn ip(ip: &str) -> Option<IpAddr> {
        ip.parse().ok()
    }

    #[test]
    fn a_trusted_proxy_names_the_client() {
        let proxy = Some("127.0.0.1");
        assert_eq!(client(proxy, &["192.0.2.1"]), ip("192.0.2.1"));
        assert_eq!(client(None, &["2001:db8::1"]), ip("2001:db8::1"));
        assert_eq!(
            client(Some("::ffff:127.0.0.1"), &["192.0.2.1"]),
            ip("192.0.2.1")
        );
    }

    #[test]
    fn what_the_client_sent_itself_is_ignored() {
        let proxy = Some("127.0.0.1");
        assert_eq!(client(proxy, &["10.0.0.1, 192.0.2.1"]), ip("192.0.2.1"));
        assert_eq!(client(proxy, &["10.0.0.1", "192.0.2.1"]), ip("192.0.2.1"));
        assert_eq!(
            client(proxy, &["nonsense, 192.0.2.1, 127.0.0.1"]),
            ip("192.0.2.1")
        );
    }

    #[test]
    fn otherwise_nobody_is_named() {
        let proxy = Some("127.0.0.1");
        assert_eq!(client(Some("192.0.2.9"), &["10.0.0.1"]), None);
        assert_eq!(client(proxy, &[]), None);
        assert_eq!(client(None, &[]), None);
        assert_eq!(client(proxy, &["127.0.0.1"]), None);
        assert_eq!(client(proxy, &["10.0.0.1, unknown"]), None);
    }
}
