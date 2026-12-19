#![forbid(unsafe_code)]

#![forbid(unsafe_code)]

pub mod codec;
#[cfg(feature = "crypto")]
pub mod crypto;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod mux;
pub mod params;
pub mod record;
#[cfg(feature = "crypto")]
pub mod secure;
pub mod service;
pub mod varint;

pub use codec::{IterPair, Pair, ReadError, Reader, pairs};
pub use error::ErrorCode;
pub use frame::{Direction, Frame, FrameError, Urgency, frames};
pub use handshake::{
    AuthMethod, ClientHello, Handshake, HandshakeClose, HandshakeError, Retry, ServerHello,
};
pub use mux::{
    Mux, MuxError, MuxEvent, MuxLimits, Priority, RecvState, Role, SendState, StreamId, StreamState,
};
pub use params::{AuthMethodParam, Extension, Param, ParamsError, Profile, Service, SessionParams};
pub use record::{Record, RecordError, RecordType, records};
#[cfg(feature = "crypto")]
pub use secure::{DatagramRecord, OpenedRecord, RecordCipher, ReplayWindow, SecureError};
pub use service::{
    CapabilitiesRequest, DeliveryMode, ExtensionRequest, ExtensionResponse, GroupFilter, Host,
    IpFamily, IpGroup, IpRequest, IpResponse, Request, Response, ResponseStatus, ServiceError,
    ServiceId, ServiceRequest, TcpRequest, UdpRequest, UdpResponse,
};
pub use varint::{
    DecodeError as VarIntDecodeError, EncodeError as VarIntEncodeError, MAX as VARINT_MAX,
};
