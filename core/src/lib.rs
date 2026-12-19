#![forbid(unsafe_code)]

pub mod codec;
#[cfg(feature = "crypto")]
pub mod crypto;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod params;
pub mod record;
pub mod varint;

pub use codec::{IterPair, Pair, ReadError, Reader, pairs};
pub use error::ErrorCode;
pub use frame::{Direction, Frame, FrameError, Urgency, frames};
pub use handshake::{
    AuthMethod, ClientHello, Handshake, HandshakeClose, HandshakeError, Retry, ServerHello,
};
pub use params::{AuthMethodParam, Extension, Param, ParamsError, Profile, Service, SessionParams};
pub use record::{Record, RecordError, RecordType, records};
pub use varint::{
    DecodeError as VarIntDecodeError, EncodeError as VarIntEncodeError, MAX as VARINT_MAX,
};
