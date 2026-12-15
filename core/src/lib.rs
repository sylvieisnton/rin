#![forbid(unsafe_code)]

pub mod codec;
pub mod error;
pub mod frame;
pub mod record;
pub mod varint;

pub use codec::{ReadError, Reader, Pair, IterPair, pairs};
pub use error::ErrorCode;
pub use frame::{Direction, Frame, FrameError, Urgency, frames};
pub use record::{Record, RecordError, RecordType, records};
pub use varint::{
    DecodeError as VarIntDecodeError, EncodeError as VarIntEncodeError, MAX as VARINT_MAX,
};
