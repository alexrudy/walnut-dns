use std::{
    convert::Infallible,
    io,
    marker::PhantomData,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use chateau::info::ConnectionInfo;
use futures::future::BoxFuture;
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use tokio_util::codec::{Decoder, Encoder as _};
use tracing::debug;
use walnut_proto::op::Message;

use crate::messages::{Protocol, server::Decoded};
use crate::{
    codec::{CodecError, DnsCodec, DnsCodecRecovery, DnsRequest},
    error::HickoryError,
};

const MIME_APPLICATION_DNS: &str = "application/dns-message";

#[derive(Debug)]
pub struct DnsBody {
    data: Option<Bytes>,
}

impl DnsBody {
    pub fn new(data: Bytes) -> Self {
        Self { data: Some(data) }
    }

    pub fn empty() -> Self {
        Self { data: None }
    }
}

impl http_body::Body for DnsBody {
    type Data = Bytes;

    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.data.take().map(|d| Ok(http_body::Frame::data(d))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.data
            .as_ref()
            .map(|data| http_body::SizeHint::with_exact(u64::try_from(data.remaining()).unwrap()))
            .unwrap_or_else(|| http_body::SizeHint::with_exact(0))
    }
}

/// The largest DNS message there can be.
pub const MAX_MESSAGE_SIZE: usize = u16::MAX as usize;

/// A request extension naming who a request is from, when the connection does not
/// say: behind a reverse proxy, for instance. `None` means nobody can tell, and it
/// overrides the connection's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub Option<SocketAddr>);

/// Serve DNS over HTTP ([RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484)).
#[derive(Debug, Clone, Default)]
pub struct DnsOverHttpLayer {
    _priv: (),
}

impl DnsOverHttpLayer {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<S> tower::Layer<S> for DnsOverHttpLayer {
    type Service = DnsOverHttp<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DnsOverHttp::new(inner)
    }
}

/// Turns HTTP requests into DNS messages for the inner service.
///
/// The path is not checked. A bad request gets an HTTP error status. The client's
/// address is taken from a [`ClientAddress`] extension, or else from the
/// connection's [`ConnectionInfo`]; with neither, the DNS request has no peer.
#[derive(Debug, Clone)]
pub struct DnsOverHttp<S> {
    dns_service: S,
}

impl<S> DnsOverHttp<S> {
    pub fn new(dns_service: S) -> Self {
        Self { dns_service }
    }
}

impl<S, B> tower::Service<http::Request<B>> for DnsOverHttp<S>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
    B: http_body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = http::Response<DnsBody>;

    type Error = HickoryError;

    type Future = BoxFuture<'static, Result<Self::Response, HickoryError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.dns_service.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let replacement = self.dns_service.clone();
        let service = std::mem::replace(&mut self.dns_service, replacement);
        Box::pin(answer(service, req))
    }
}

fn client_address<B>(request: &http::Request<B>) -> Option<SocketAddr> {
    match request.extensions().get::<ClientAddress>() {
        Some(client) => client.0,
        None => request
            .extensions()
            .get::<ConnectionInfo<SocketAddr>>()
            .map(|info| *info.remote_addr()),
    }
}

/// An HTTP response with a status and nothing else.
fn status(version: http::Version, status: http::StatusCode) -> http::Response<DnsBody> {
    let mut response = http::Response::new(DnsBody::empty());
    *response.status_mut() = status;
    *response.version_mut() = version;
    response
}

/// The DNS message a request carries, or the status which says what is wrong with it.
async fn read_message<B>(request: http::Request<B>) -> Result<BytesMut, http::StatusCode>
where
    B: http_body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use http::StatusCode;

    match *request.method() {
        http::Method::GET => {
            let value = request
                .uri()
                .query()
                .and_then(|query| query.split('&').find_map(|item| item.strip_prefix("dns=")))
                .ok_or(StatusCode::BAD_REQUEST)?;
            // Four characters of base64 carry three bytes.
            if value.len() > MAX_MESSAGE_SIZE.div_ceil(3) * 4 {
                return Err(StatusCode::URI_TOO_LONG);
            }
            let data = data_encoding::BASE64URL_NOPAD
                .decode(value.as_bytes())
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            Ok(Bytes::from(data).into())
        }
        http::Method::POST => {
            if !request
                .headers()
                .get(http::header::CONTENT_TYPE)
                .is_some_and(|value| value == MIME_APPLICATION_DNS)
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            let body = std::pin::pin!(Limited::new(request.into_body(), MAX_MESSAGE_SIZE));
            let collected = body.collect().await.map_err(|error| {
                if error.is::<LengthLimitError>() {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                }
            })?;
            Ok(collected.to_bytes().into())
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn answer<S, B>(
    mut service: S,
    request: http::Request<B>,
) -> Result<http::Response<DnsBody>, HickoryError>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    B: http_body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let version = request.version();
    let address = client_address(&request);
    let mut bytes = match read_message(request).await {
        Ok(bytes) => bytes,
        Err(code) => {
            debug!(%code, "DNS over HTTPS got an invalid request");
            let mut response = status(version, code);
            if code == http::StatusCode::METHOD_NOT_ALLOWED {
                response.headers_mut().insert(
                    http::header::ALLOW,
                    http::HeaderValue::from_static("GET, POST"),
                );
            }
            return Ok(response);
        }
    };

    let mut codec: DnsCodecRecovery<Message, Decoded<Message>> =
        DnsCodec::new(false, None).with_recovery();
    let message = match codec.decode(&mut bytes) {
        Ok(Some(request)) => {
            let request = match address {
                Some(address) => request.with_address(address, Protocol::Https),
                None => request.without_address(Protocol::Https),
            };
            match request {
                DnsRequest::Message(request) => service.call(request.message).await?,
                DnsRequest::Failed((response, _)) => response,
            }
        }
        Err(CodecError::FailedMessage(header, response_code)) => {
            Message::error_msg(header.id, header.op_code, response_code)
        }
        Ok(None) | Err(_) => {
            debug!("DNS over HTTPS got something which is not a DNS message");
            return Ok(status(version, http::StatusCode::BAD_REQUEST));
        }
    };

    let mut buffer = BytesMut::with_capacity(512);
    codec.encode(message, &mut buffer)?;

    let mut response = status(version, http::StatusCode::OK);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(MIME_APPLICATION_DNS),
    );
    response
        .headers_mut()
        .insert(http::header::CONTENT_LENGTH, buffer.len().into());
    *response.body_mut() = DnsBody::new(buffer.freeze());
    Ok(response)
}

#[derive(Debug, Clone)]
pub struct VerifyRequest {
    version: http::Version,
    name_server: Option<String>,
    path: String,
}

impl VerifyRequest {
    pub fn new(version: http::Version, name_server: Option<String>, path: String) -> Self {
        Self {
            version,
            name_server,
            path,
        }
    }

    pub fn verify<B>(&self, request: &http::Request<B>) -> Result<(), io::Error> {
        let uri = request.uri();
        if uri.path() != self.path {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "URI Path mismatch",
            ));
        }

        if let Some(name_server) = &self.name_server {
            if let Some(authority) = uri.authority() {
                if authority.host() != name_server {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Incorrect authority",
                    ));
                }
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Request is missing authority",
                ));
            }
        }

        if request.version() != self.version {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Wrong HTTP version",
            ));
        }

        // Only a POST has a body to describe.
        if request.method() == http::Method::POST {
            match request
                .headers()
                .get(http::header::CONTENT_TYPE)
                .map(|v| v.to_str())
            {
                Some(Ok(ctype)) if ctype == MIME_APPLICATION_DNS => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported content type",
                    ));
                }
            };
        }

        match request
            .headers()
            .get(http::header::ACCEPT)
            .map(|v| v.to_str())
        {
            Some(Ok(ctype)) => {
                let mut found = false;
                for mime_and_quality in ctype.split(',') {
                    let mut parts = mime_and_quality.splitn(2, ';');
                    match parts.next() {
                        Some(mime) if mime.trim() == "*/*" => {
                            found = true;
                            break;
                        }
                        Some(mime) if mime.trim() == MIME_APPLICATION_DNS => {
                            found = true;
                            break;
                        }
                        Some(mime) if mime.trim() == "application/*" => {
                            found = true;
                            break;
                        }
                        _ => continue,
                    }
                }

                if !found {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "no supported accept type",
                    ));
                }
            }
            Some(Err(e)) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            // Accept is recommended, not required.
            None => {}
        };

        Ok(())
    }
}

pub struct VerifyDNSOverHTTP<S> {
    service: S,
    verify: Option<VerifyRequest>,
}

impl<B, S> tower::Service<http::Request<B>> for VerifyDNSOverHTTP<S>
where
    S: tower::Service<http::Request<B>>,
    S::Error: Into<HickoryError>,
{
    type Response = S::Response;

    type Error = HickoryError;

    type Future = VerifyDOHFuture<S::Future, S::Response, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        if let Some(verify) = &self.verify
            && let Err(error) = verify.verify(&req)
        {
            debug!(%error, "DNS over HTTPS got an invalid request");
            return VerifyDOHFuture::error(error);
        }

        VerifyDOHFuture::future(self.service.call(req))
    }
}

#[pin_project::pin_project(project=VDoHProjected)]
enum VDoHState<F> {
    Future(#[pin] F),
    Error(Option<HickoryError>),
}

#[pin_project::pin_project]
pub struct VerifyDOHFuture<F, R, E> {
    #[pin]
    state: VDoHState<F>,
    _response: PhantomData<fn() -> (R, E)>,
}

impl<F, R, E> VerifyDOHFuture<F, R, E> {
    fn error(error: io::Error) -> Self {
        Self {
            state: VDoHState::Error(Some(HickoryError::Recv(error))),
            _response: PhantomData,
        }
    }

    fn future(future: F) -> Self {
        Self {
            state: VDoHState::Future(future),
            _response: PhantomData,
        }
    }
}

impl<F, R, E> Future for VerifyDOHFuture<F, R, E>
where
    F: Future<Output = Result<R, E>>,
    E: Into<HickoryError>,
{
    type Output = Result<R, HickoryError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().state.project() {
            VDoHProjected::Future(future) => future.poll(cx).map_err(Into::into),
            VDoHProjected::Error(error) => {
                Poll::Ready(Err(error.take().expect("polled after error returned")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::Full;
    use tower::ServiceExt as _;
    use walnut_proto::op::Query;
    use walnut_proto::rr::RecordType;
    use walnut_proto::serialize::binary::BinEncodable as _;

    use super::*;

    fn query() -> Vec<u8> {
        let mut message = Message::query();
        message.add_query(Query::query("example.com.".parse().unwrap(), RecordType::A));
        message.to_bytes().unwrap()
    }

    fn post(body: Vec<u8>) -> http::Request<Full<Bytes>> {
        http::Request::post("/dns-query")
            .header(http::header::CONTENT_TYPE, MIME_APPLICATION_DNS)
            .body(Full::new(body.into()))
            .unwrap()
    }

    /// The status of the response, and who the DNS service was told had asked.
    async fn send(request: http::Request<Full<Bytes>>) -> (u16, Option<Option<SocketAddr>>) {
        let asked = std::sync::Arc::new(parking_lot::Mutex::new(None));
        let record = asked.clone();
        let service = tower::service_fn(move |request: Decoded<Message>| {
            *record.lock() = Some(request.peer());
            std::future::ready(Ok::<_, HickoryError>(request.into_inner()))
        });
        let response = DnsOverHttp::new(service).oneshot(request).await.unwrap();
        let asked = *asked.lock();
        (response.status().as_u16(), asked)
    }

    #[tokio::test]
    async fn get_and_post_reach_the_service() {
        assert_eq!(send(post(query())).await, (200, Some(None)));

        let encoded = data_encoding::BASE64URL_NOPAD.encode(&query());
        let get = http::Request::get(format!("/dns-query?dns={encoded}"))
            .body(Full::default())
            .unwrap();
        assert_eq!(send(get).await, (200, Some(None)));
    }

    #[tokio::test]
    async fn the_client_address_extension_overrides_the_connection() {
        let address: SocketAddr = "192.0.2.1:0".parse().unwrap();
        let mut request = post(query());
        request
            .extensions_mut()
            .insert(ClientAddress(Some(address)));
        assert_eq!(send(request).await, (200, Some(Some(address))));
    }

    #[tokio::test]
    async fn bad_requests_get_a_status() {
        let empty = |request: http::request::Builder| request.body(Full::default()).unwrap();
        for (request, code) in [
            (empty(http::Request::get("/dns-query")), 400),
            (empty(http::Request::get("/dns-query?dns=!!")), 400),
            (empty(http::Request::put("/dns-query")), 405),
            (empty(http::Request::post("/dns-query")), 415),
            (post(vec![1, 2, 3]), 400),
            (post(vec![0; MAX_MESSAGE_SIZE + 1]), 413),
        ] {
            assert_eq!(send(request).await, (code, None));
        }
    }
}
