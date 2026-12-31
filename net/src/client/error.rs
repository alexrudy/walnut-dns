use chateau::client::conn::ConnectionError;
use walnut_proto::ProtocolError;
use walnut_proto::op::{Metadata, ResponseCode};

use crate::codec::CodecError;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum DnsClientError {
    #[error("DNS Protocol: {0}")]
    DnsProtocol(#[from] ProtocolError),

    #[error("Invalid response for message {}: {}", .0.id, .1)]
    Response(Metadata, ResponseCode),

    #[cfg(feature = "h2")]
    #[error("Http Request Error: {0}")]
    Http(#[from] hyper::Error),

    #[error(transparent)]
    Service(Box<dyn std::error::Error + Send + Sync>),

    #[error("Transport Error: {0}")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Protocol Error: {0}")]
    Protocol(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Connection closed")]
    Closed,

    #[error("Request timed out")]
    Timeout,

    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    #[error(
        "Response did not preserve the case of the query name: sent {sent}, received {received}"
    )]
    CaseMismatch { sent: String, received: String },

    #[error("Unavailalbe: {0}")]
    Unavailable(String),

    #[error("Cache: {0}")]
    Cache(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("Too many CNAME lookups attempted: {0}")]
    CNameLimitExceeded(usize),
}

impl DnsClientError {
    /// Did the request fail because of the transport, rather than because of the server's answer?
    ///
    /// A well-formed answer from the server (even an error response) will not
    /// change by asking again, but a failed transport may succeed over another one.
    pub fn is_transport_failure(&self) -> bool {
        matches!(
            self,
            DnsClientError::Transport(_)
                | DnsClientError::Protocol(_)
                | DnsClientError::Service(_)
                | DnsClientError::Closed
                | DnsClientError::Timeout
                | DnsClientError::InvalidResponse(_)
                | DnsClientError::Unavailable(_)
        )
    }
}

impl From<CodecError> for DnsClientError {
    fn from(value: CodecError) -> Self {
        match value {
            CodecError::DropMessage(proto_error, _) | CodecError::Protocol(proto_error) => {
                DnsClientError::DnsProtocol(proto_error)
            }
            CodecError::FailedMessage(header, response_code) => {
                DnsClientError::Response(header.metadata, response_code)
            }
            CodecError::IO(_) => DnsClientError::Closed,
        }
    }
}

impl<T, P, S> From<ConnectionError<T, P, S>> for DnsClientError
where
    T: Into<BoxError>,
    P: Into<BoxError>,
    S: Into<BoxError>,
{
    fn from(error: ConnectionError<T, P, S>) -> Self {
        match error {
            ConnectionError::Connecting(error) => DnsClientError::Transport(error.into()),
            ConnectionError::Handshaking(error) => DnsClientError::Protocol(error.into()),
            // The connection's own errors are already `DnsClientError`s, which
            // the connection manager boxes. Unbox them rather than nesting.
            ConnectionError::Service(error) => {
                let error: BoxError = error.into();
                match error.downcast::<DnsClientError>() {
                    Ok(error) => *error,
                    Err(error) => DnsClientError::Service(error),
                }
            }
            ConnectionError::Unavailable => {
                DnsClientError::Unavailable("UDP Connection not possible".into())
            }
            ConnectionError::Key(_) => unreachable!("No key used by manager"),
            _ => panic!("unknown error type"),
        }
    }
}
