use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::{Buf, BufMut};
use chateau::client::conn::protocol::framed::Tagged;
use tokio_util::codec::{Decoder, Encoder};
use tracing::{debug, error, trace};
use walnut_proto::ProtocolError;
use walnut_proto::op::{Edns, Header, Metadata, ResponseCode};
use walnut_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};

use crate::messages::Protocol;
use crate::messages::server::{Decoded, Request};
use crate::server::response::encode_fallback_servfail_response;
use walnut_proto::op::Message;

/// Max size for the UDP receive buffer as recommended by
/// [RFC6891](https://datatracker.ietf.org/doc/html/rfc6891#section-6.2.5).
pub const MAX_RECEIVE_BUFFER_SIZE: usize = 4_096;

/// The wire codec for standard DNS messages defined in RFC 1035.
pub struct DnsCodec<Req, Res> {
    length_delimited: bool,
    max_message_size: Option<u16>,
    message: PhantomData<fn(Req) -> Res>,
}

impl<Req, Res> fmt::Debug for DnsCodec<Req, Res> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsCodec")
            .field("length_delimited", &self.length_delimited)
            .field("max_response_size", &self.max_message_size)
            .finish()
    }
}

impl<Req, Res> Clone for DnsCodec<Req, Res> {
    fn clone(&self) -> Self {
        Self {
            length_delimited: self.length_delimited,
            max_message_size: self.max_message_size,
            message: PhantomData,
        }
    }
}

impl<Req, Res> DnsCodec<Req, Res> {
    pub fn new_for_protocol(protocol: Protocol) -> Self {
        let (length_delimited, max_response_size) = match protocol {
            Protocol::Tcp => (true, Some(u16::MAX)),
            #[cfg(feature = "tls")]
            Protocol::Tls => (true, Some(u16::MAX)),
            Protocol::Udp => (false, Some(MAX_RECEIVE_BUFFER_SIZE as u16)),
            #[cfg(feature = "http")]
            Protocol::Https => (false, None),
        };

        Self::new(length_delimited, max_response_size)
    }

    pub fn new(length_delimited: bool, max_response_size: Option<u16>) -> Self {
        Self {
            length_delimited,
            max_message_size: max_response_size,
            message: PhantomData,
        }
    }

    pub fn with_recovery(self) -> DnsCodecRecovery<Req, Res> {
        DnsCodecRecovery::new(self)
    }

    fn parse_length(&mut self, src: &mut bytes::BytesMut) -> Option<usize> {
        if src.len() < 2 {
            // Not enough data to read length marker
            return None;
        }

        let mut length_bytes = [0u8; 2];
        length_bytes.copy_from_slice(&src[..2]);
        let length = u16::from_be_bytes(length_bytes) as usize;

        if src.len() < (length + 2) {
            src.reserve((length + 2) - src.len());
            // Not enough data to read entire message
            return None;
        }
        trace!("decode len={length}");
        src.advance(2);
        Some(length)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("Failed to decode message, dropping")]
    DropMessage(#[source] ProtocolError, usize),

    #[error("Invalid message: {0}")]
    Protocol(#[source] ProtocolError),

    #[error("Failed to handle message {}: {}", .0.id, .1)]
    FailedMessage(Header, ResponseCode),

    #[error(transparent)]
    IO(#[from] std::io::Error),
}

/// Request decoded from a codec
///
/// The Failed condition indicates that the codec errored, but was still able
/// to process enough information to send a response.
#[derive(Debug)]
pub enum MessageDecoded<M> {
    Message(M),
    Failed(Header, ResponseCode),
}

impl MessageDecoded<Decoded<Message>> {
    pub fn with_address(self, addr: SocketAddr, protocol: Protocol) -> DnsRequest {
        match self {
            MessageDecoded::Message(message_request) => DnsRequest::Message(Request {
                message: message_request.with_peer(addr),
                protocol,
                src: addr,
            }),
            MessageDecoded::Failed(header, response_code) => DnsRequest::Failed((
                Message::error_msg(header.id, header.op_code, response_code),
                addr,
            )),
        }
    }

    pub fn without_address(self, protocol: Protocol) -> DnsRequest {
        match self {
            MessageDecoded::Message(message_request) => DnsRequest::Message(Request {
                message: message_request,
                protocol,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            }),
            MessageDecoded::Failed(header, response_code) => DnsRequest::Failed((
                Message::error_msg(header.id, header.op_code, response_code),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )),
        }
    }
}

impl<M> Tagged for MessageDecoded<M>
where
    M: Tagged<Tag = u16>,
{
    type Tag = u16;

    fn tag(&self) -> Self::Tag {
        match self {
            MessageDecoded::Message(msg) => msg.tag(),
            MessageDecoded::Failed(header, _) => header.id,
        }
    }
}

/// A Request parsed from the codec, with address and protocol information
/// attached. This must be done after the codec, since the codec is agnostic
/// to the underlying protocol.
#[derive(Debug)]
pub enum DnsRequest {
    Message(Request),
    Failed((Message, SocketAddr)),
}

impl<Req, Res> Decoder for DnsCodec<Req, Res>
where
    Res: for<'a> BinDecodable<'a>,
{
    type Item = Res;
    type Error = CodecError;

    fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let length = if self.length_delimited {
            match self.parse_length(src) {
                Some(length) => length,
                None => return Ok(None),
            }
        } else {
            src.len()
        };

        if src.is_empty() {
            // No data to decode.
            return Ok(None);
        }

        trace!("decode buffer={}", src.len());

        let mut decoder = BinDecoder::new(src);
        let message = Res::read(&mut decoder)
            .map_err(|error| CodecError::DropMessage(error.into(), length))?;
        src.advance(length);
        Ok(Some(message))
    }
}

pub trait DnsMessage {
    fn header(&self) -> &Metadata;
    fn extensions(&self) -> Option<&Edns>;
}

impl DnsMessage for Message {
    fn header(&self) -> &Metadata {
        &self.metadata
    }

    fn extensions(&self) -> Option<&Edns> {
        self.edns.as_ref()
    }
}

impl<M> DnsMessage for Decoded<M>
where
    M: DnsMessage,
{
    fn header(&self) -> &Metadata {
        M::header(self)
    }

    fn extensions(&self) -> Option<&Edns> {
        M::extensions(self)
    }
}

impl<T, A> DnsMessage for (T, A)
where
    T: DnsMessage,
{
    fn header(&self) -> &Metadata {
        self.0.header()
    }

    fn extensions(&self) -> Option<&Edns> {
        self.0.extensions()
    }
}

impl<Req, Res> Encoder<Req> for DnsCodec<Req, Res>
where
    Req: DnsMessage + BinEncodable,
{
    type Error = CodecError;

    fn encode(&mut self, req: Req, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
        let id = req.header().id;
        trace!(
            id,
            response_code = %req.header().response_code,
            type=%req.header().message_type,
            "encoding",
        );
        let mut buffer = Vec::with_capacity(512);
        {
            let mut encoder = BinEncoder::new(&mut buffer);

            // Set an appropriate maximum on the encoder.
            //
            // Stream transports (TCP/TLS) are limited only by the 16-bit length prefix.
            // Datagram transports (UDP) are limited to the size negotiated for the
            // message: the EDNS payload size if it carries an OPT record (RFC 6891), or
            // 512 bytes otherwise (RFC 1035), and never more than the codec's own limit.
            // For responses, the EDNS layer sets the OPT payload size to the value
            // negotiated with the client, so it is the single source of truth here.
            let max_size = if self.length_delimited {
                self.max_message_size
            } else {
                self.max_message_size.map(|limit| {
                    let negotiated = req.extensions().map_or(512, |edns| edns.max_payload());
                    negotiated.min(limit)
                })
            };

            if let Some(max_size) = max_size {
                trace!("setting max size: {max_size}");
                encoder.set_max_size(max_size);
            }

            req.emit(&mut encoder)
        }
        .or_else(|error| {
            error!(%error, "error encoding message, sending servfail");
            encode_fallback_servfail_response(id, &mut buffer)
        })
        .map_err(CodecError::Protocol)?;

        fn write_length(dst: &mut bytes::BytesMut, n: usize) {
            if dst.len() < (n + 2) {
                let additional = (n + 2) - dst.len();
                dst.reserve(additional);
            }
            dst.put(u16::to_be_bytes(n as u16).as_slice());
        }

        if self.length_delimited {
            write_length(dst, buffer.len())
        } else {
            let n = buffer.len();
            if dst.len() < n {
                let additional = n - dst.len();
                dst.reserve(additional);
            }
        }

        dst.put(&*buffer);
        Ok(())
    }
}

pub struct DnsCodecRecovery<Req, Res> {
    codec: DnsCodec<Req, Res>,
}

impl<Req, Res> DnsCodecRecovery<Req, Res> {
    pub fn new(codec: DnsCodec<Req, Res>) -> Self {
        Self { codec }
    }
}

impl<Req, Res> fmt::Debug for DnsCodecRecovery<Req, Res> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsCodecRecovery")
            .field("codec", &self.codec)
            .finish()
    }
}

impl<Req, Res> Clone for DnsCodecRecovery<Req, Res> {
    fn clone(&self) -> Self {
        Self {
            codec: self.codec.clone(),
        }
    }
}

impl<Req, Res> Decoder for DnsCodecRecovery<Req, Res>
where
    Res: for<'a> BinDecodable<'a>,
{
    type Item = MessageDecoded<Res>;
    type Error = CodecError;

    fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.codec.decode(src) {
            Ok(Some(message)) => Ok(Some(MessageDecoded::Message(message))),
            Ok(None) => Ok(None),
            Err(CodecError::DropMessage(error, length)) => {
                // Try to just parse the header, if that fails, just drop the message.
                // Only read within this message: over TCP, `src` may already hold the next one.
                let mut decoder = BinDecoder::new(&src[..length]);
                match Header::read(&mut decoder) {
                    Ok(header) => {
                        debug!(%error, "failed to parse message, sending error");
                        src.advance(length);
                        Ok(Some(MessageDecoded::Failed(header, ResponseCode::FormErr)))
                    }
                    Err(_) => {
                        debug!(%error, "failed to parse header");
                        // Consume the bad message, otherwise the next decode reads the same bytes again.
                        src.advance(length);
                        Err(CodecError::DropMessage(error, length))
                    }
                }
            }
            Err(error) => Err(error),
        }
    }
}

impl<Req, Res> Encoder<Req> for DnsCodecRecovery<Req, Res>
where
    Req: DnsMessage + BinEncodable,
{
    type Error = CodecError;

    fn encode(&mut self, item: Req, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
        self.codec.encode(item, dst)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bytes::BytesMut;
    use tokio_util::codec::Decoder;
    use walnut_proto::op::{Message, Query};
    use walnut_proto::rr::{Name, RecordType};

    use super::*;

    #[test]
    fn recovery_consumes_malformed_message_before_the_next_one() {
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::A,
        ));
        let id = query.metadata.id;
        let encoded = query.to_vec().unwrap();

        // A length-delimited body too short to hold a header, followed by a valid query.
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&[0, 4]);
        buffer.extend_from_slice(b"junk");
        buffer.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        buffer.extend_from_slice(&encoded);

        let mut codec: DnsCodecRecovery<Message, Message> =
            DnsCodec::new(true, None).with_recovery();

        assert!(matches!(
            codec.decode(&mut buffer),
            Err(CodecError::DropMessage(..))
        ));

        // The header must come from the junk message alone, so the next decode sees the query
        // rather than a FormErr built from the junk and the query's bytes.
        match codec.decode(&mut buffer) {
            Ok(Some(MessageDecoded::Message(message))) => assert_eq!(message.metadata.id, id),
            other => panic!("expected the query after the malformed message, got {other:?}"),
        }
        assert!(buffer.is_empty());
    }
}

#[cfg(test)]
mod size_tests {
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    use bytes::BytesMut;
    use tokio_util::codec::Encoder;
    use walnut_proto::op::{Edns, Message, MessageType, OpCode, Query};
    use walnut_proto::rr::rdata::A;
    use walnut_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    /// A response with enough A records to need ~1.7KB on the wire.
    fn big_response(edns_payload: Option<u16>) -> Message {
        let name = Name::from_str("big.example.com.").unwrap();
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::A));
        for i in 0..100u8 {
            message.add_answer(Record::from_rdata(
                name.clone(),
                300.into(),
                RData::A(A(Ipv4Addr::new(10, 0, 0, i))),
            ));
        }
        if let Some(size) = edns_payload {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            message.set_edns(edns);
        }
        message
    }

    fn encode(protocol: Protocol, message: Message) -> Message {
        let mut codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(protocol);
        let mut dst = BytesMut::new();
        codec.encode(message, &mut dst).unwrap();
        // Strip the length prefix on stream transports.
        let bytes = if matches!(protocol, Protocol::Tcp) {
            &dst[2..]
        } else {
            &dst[..]
        };
        Message::from_vec(bytes).unwrap()
    }

    #[test]
    fn udp_without_edns_is_limited_to_512() {
        let wire = {
            let mut codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(Protocol::Udp);
            let mut dst = BytesMut::new();
            codec.encode(big_response(None), &mut dst).unwrap();
            dst
        };
        assert!(wire.len() <= 512, "got {} bytes", wire.len());
        let decoded = Message::from_vec(&wire).unwrap();
        assert!(decoded.metadata.truncation, "TC must be set");
    }

    #[test]
    fn udp_honors_negotiated_edns_size() {
        let decoded = encode(Protocol::Udp, big_response(Some(4096)));
        assert!(!decoded.metadata.truncation);
        assert_eq!(decoded.answers.len(), 100);

        let decoded = encode(Protocol::Udp, big_response(Some(1232)));
        assert!(decoded.metadata.truncation);
        assert!(decoded.answers.len() < 100);
    }

    #[test]
    fn tcp_is_not_limited_by_edns() {
        let decoded = encode(Protocol::Tcp, big_response(None));
        assert!(!decoded.metadata.truncation);
        assert_eq!(decoded.answers.len(), 100);
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use bytes::Bytes;

    fn decoded() -> MessageDecoded<Decoded<Message>> {
        MessageDecoded::Message(Decoded::new(Message::query(), Bytes::new()))
    }

    #[test]
    fn with_address_records_the_peer() {
        let addr: SocketAddr = "192.0.2.7:5300".parse().unwrap();
        let DnsRequest::Message(request) = decoded().with_address(addr, Protocol::Udp) else {
            panic!("expected a message");
        };
        assert_eq!(request.message.peer(), Some(addr));
        assert_eq!(request.src, addr);
    }

    #[test]
    fn without_address_has_no_peer() {
        let DnsRequest::Message(request) = decoded().without_address(Protocol::Tcp) else {
            panic!("expected a message");
        };
        assert_eq!(request.message.peer(), None);
    }
}
