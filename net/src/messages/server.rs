use std::{
    net::SocketAddr,
    ops::{Deref, DerefMut},
};

use bytes::Bytes;
use chateau::client::conn::protocol::framed::Tagged;
use walnut_proto::{
    ProtocolError,
    op::{Message, Query},
    serialize::binary::{BinDecodable, BinEncodable, BinEncoder, DecodeError},
};

use super::Protocol;
use walnut_proto::rr::Record;

/// A wrapper message type which retains the raw bytes
/// along with the decoded message.
#[derive(Debug, Clone)]
pub struct Decoded<M> {
    message: M,

    /// The raw bytes of the incoming message
    raw: Bytes,

    /// Where the message came from, when the transport knows.
    peer: Option<SocketAddr>,
}

impl<M> Decoded<M> {
    pub fn new(message: M, raw: Bytes) -> Self {
        Self {
            message,
            raw,
            peer: None,
        }
    }

    /// Record the address the message was received from.
    pub fn with_peer(mut self, peer: SocketAddr) -> Self {
        self.peer = Some(peer);
        self
    }

    /// The address the message was received from, if the transport knew it.
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn into_inner(self) -> M {
        self.message
    }

    pub fn raw(&self) -> &Bytes {
        &self.raw
    }
}

impl<M> AsRef<M> for Decoded<M> {
    fn as_ref(&self) -> &M {
        &self.message
    }
}

impl<M> Deref for Decoded<M> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl<M> DerefMut for Decoded<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.message
    }
}

impl<M> Tagged for Decoded<M>
where
    M: Tagged,
{
    type Tag = <M as Tagged>::Tag;

    fn tag(&self) -> Self::Tag {
        self.message.tag()
    }
}

impl<M> BinEncodable for Decoded<M>
where
    M: BinEncodable,
{
    fn emit(&self, encoder: &mut BinEncoder<'_>) -> Result<(), ProtocolError> {
        self.message.emit(encoder)
    }
}

impl<'r, M> BinDecodable<'r> for Decoded<M>
where
    M: BinDecodable<'r>,
{
    fn read(
        reader: &mut walnut_proto::serialize::binary::BinDecoder<'r>,
    ) -> Result<Self, DecodeError> {
        let start = reader.index();
        let msg = M::read(reader)?;
        let raw = reader.slice_from(start)?;
        Ok(Decoded::new(msg, Bytes::copy_from_slice(raw)))
    }
}

/// A wrapper type for a request, containing the decoded message and request info.
#[derive(Debug, Clone)]
pub struct Request {
    pub message: Decoded<Message>,
    pub protocol: Protocol,
    pub src: SocketAddr,
}

/// A type which represents an MessageRequest for dynamic Update.
pub trait UpdateRequest {
    /// Id of the Message
    fn id(&self) -> u16;

    /// Zone being updated, this should be the query of a Message
    fn zone(&self) -> Result<&Query, ProtocolError>;

    /// Prerequisites map to the answers of a Message
    fn prerequisites(&self) -> &[Record];

    /// Records to update map to the name_servers of a Message
    fn updates(&self) -> &[Record];

    /// Additional records
    fn additionals(&self) -> &[Record];
}

impl UpdateRequest for Message {
    fn id(&self) -> u16 {
        self.metadata.id
    }

    fn zone(&self) -> Result<&Query, ProtocolError> {
        // RFC 2136 says "the Zone Section is allowed to contain exactly one record."
        self.queries
            .first()
            .ok_or_else(|| DecodeError::BadQueryCount(0).into())
    }

    fn prerequisites(&self) -> &[Record] {
        &self.answers
    }

    fn updates(&self) -> &[Record] {
        &self.authorities
    }

    fn additionals(&self) -> &[Record] {
        &self.additionals
    }
}
