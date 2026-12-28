mod message;
mod stream;
mod websocket;

pub use message::{validate_datagram, validate_message};
pub use stream::RecordReassembler;
pub use websocket::{
    DEFAULT_SUBPROTOCOL, SubprotocolPolicy, WEBSOCKET_CLOSE_NORMAL, WEBSOCKET_CLOSE_PROTOCOL_ERROR,
    WebSocketError, WebSocketMessageKind, verify_extensions, verify_message_kind,
    websocket_close_code,
};

use crate::error::ErrorCode;
use crate::handshake::MAX_HANDSHAKE;
use crate::params::{DEFAULT_MAX_RECORD_SIZE, MAX_MAX_RECORD_SIZE, MIN_MAX_RECORD_SIZE};
use crate::record::RecordType;
use crate::varint;

pub const PROTECTED_RECORD_OVERHEAD: usize = 16;
pub const MAX_RECORD_HEADER_SIZE: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierClass {
    ReliableStream,
    ReliableMessage,
    UnreliableMessage,
}

impl CarrierClass {
    pub const fn is_reliable(self) -> bool {
        matches!(self, Self::ReliableStream | Self::ReliableMessage)
    }

    pub const fn is_ordered(self) -> bool {
        self.is_reliable()
    }

    pub const fn has_message_boundaries(self) -> bool {
        matches!(self, Self::ReliableMessage | Self::UnreliableMessage)
    }
}

pub trait Carrier {
    type Error;

    fn class(&self) -> CarrierClass;

    fn can_send(&self) -> bool {
        true
    }

    fn send_record(&mut self, record: Vec<u8>) -> Result<(), Self::Error>;

    fn receive_record(&mut self) -> Result<Option<Vec<u8>>, Self::Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordLimits {
    max_record_size: u32,
}

impl Default for RecordLimits {
    fn default() -> Self {
        Self {
            max_record_size: DEFAULT_MAX_RECORD_SIZE,
        }
    }
}

impl RecordLimits {
    pub const fn new(max_record_size: u32) -> Result<Self, CarrierError> {
        if max_record_size < MIN_MAX_RECORD_SIZE || max_record_size > MAX_MAX_RECORD_SIZE {
            return Err(CarrierError::InvalidMaxRecordSize {
                size: max_record_size,
            });
        }
        Ok(Self { max_record_size })
    }

    pub const fn max_record_size(self) -> u32 {
        self.max_record_size
    }

    pub const fn body_limit(self, ty: RecordType) -> usize {
        if ty.is_plaintext() {
            MAX_HANDSHAKE
        } else {
            self.max_record_size as usize + PROTECTED_RECORD_OVERHEAD
        }
    }

    pub const fn max_message_size(self) -> usize {
        let protected = self.max_record_size as usize + PROTECTED_RECORD_OVERHEAD;
        let body = if protected > MAX_HANDSHAKE {
            protected
        } else {
            MAX_HANDSHAKE
        };
        1 + varint::encoded_len(body as u64) + body
    }

    pub const fn check_message_size(self, size: usize) -> Result<(), CarrierError> {
        let limit = self.max_message_size();
        if size > limit {
            return Err(CarrierError::MessageTooLarge { size, limit });
        }
        Ok(())
    }

    fn check_body_length(self, ty: RecordType, declared: u64) -> Result<usize, CarrierError> {
        let limit = self.body_limit(ty);
        match usize::try_from(declared) {
            Ok(length) if length <= limit => Ok(length),
            _ => Err(CarrierError::RecordTooLarge { declared, limit }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierError {
    InvalidMaxRecordSize { size: u32 },
    RecordTooLarge { declared: u64, limit: usize },
    MessageTooLarge { size: usize, limit: usize },
    TruncatedHeader,
    TruncatedRecord,
    NonCanonicalVarint,
    LengthMismatch { declared: usize, actual: usize },
    UnexpectedDatagram,
    NotDatagram { ty: u8 },
    Failed,
}

impl CarrierError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::InvalidMaxRecordSize { .. }
            | Self::UnexpectedDatagram
            | Self::NotDatagram { .. }
            | Self::Failed => ErrorCode::PROTOCOL,
            Self::RecordTooLarge { .. } | Self::MessageTooLarge { .. } => ErrorCode::SIZE,
            Self::TruncatedHeader
            | Self::TruncatedRecord
            | Self::NonCanonicalVarint
            | Self::LengthMismatch { .. } => ErrorCode::ENCODING,
        }
    }
}
