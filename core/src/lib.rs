#![forbid(unsafe_code)]

#[cfg(feature = "crypto")]
pub mod auth;
pub mod camouflage;
pub mod carrier;
pub mod codec;
#[cfg(feature = "crypto")]
pub mod crypto;
#[cfg(feature = "crypto")]
pub mod discovery;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod ip;
pub mod mux;
pub mod params;
pub mod record;
#[cfg(feature = "crypto")]
pub mod secure;
pub mod service;
#[cfg(feature = "crypto")]
pub mod session;
pub mod socket;
mod time;
pub mod varint;

#[cfg(feature = "crypto")]
pub use auth::{RetryPolicy, ServerAuthConfig, ServerAuthError, VerifiedClient};
pub use camouflage::{
    CarrierShape, CompletedCover, CoverPhase, CoverStep, CoverTraffic, DEFAULT_BUCKETS,
    DEFAULT_SHAPE_MODEL, PaddingMode, ProfileId, ProfileInfo, ProfilePolicy, RecordSizer,
    SelectedProfile, ShapeModel, Shaper, ShapingConfig, ShapingError, SizeBucket, TimingMode,
    TimingModel, pad_to, profile_info, select_profile,
};
pub use carrier::{
    Carrier, CarrierClass, CarrierError, DEFAULT_SUBPROTOCOL, MAX_RECORD_HEADER_SIZE,
    PROTECTED_RECORD_OVERHEAD, RecordLimits, RecordReassembler, SubprotocolPolicy,
    WEBSOCKET_CLOSE_NORMAL, WEBSOCKET_CLOSE_PROTOCOL_ERROR, WebSocketError, WebSocketMessageKind,
    validate_datagram, validate_message, verify_extensions, verify_message_kind,
    websocket_close_code,
};
pub use codec::{IterPair, Pair, ReadError, Reader, pairs};
#[cfg(feature = "crypto")]
pub use crypto::retry::{
    DEFAULT_RETRY_COOKIE_LIFETIME, RETRY_CLOCK_TOLERANCE, RETRY_COOKIE_LENGTH, RetryCookieError,
    issue_retry_cookie, verify_retry_cookie,
};
#[cfg(feature = "crypto")]
pub use discovery::{
    CachedDiscovery, DISCOVERY_MEDIA_TYPE, DISCOVERY_PROTOCOL, Discovery, DiscoveryCache,
    DiscoveryError, DiscoveryProfile, MAX_DISCOVERY_SIZE, MAX_PROFILES, SIGNATURE_HEADER,
};
pub use error::ErrorCode;
pub use frame::{Direction, Frame, FrameError, StreamCutoffs, Urgency, frames};
pub use handshake::{
    AuthMethod, ClientHello, Handshake, HandshakeClose, HandshakeError, Retry, ServerHello,
};
pub use ip::{
    Capsule, CapsuleError, CapsuleReader, ConfigError, Control, ControlError, DiagnosticLimiter,
    FragmentError, GroupMemberships, GroupStatus, IpConfig, IpConfigEntry, IpConfigUpdate,
    IpDelivery, IpFlow, IpFragment, IpFragmenter, IpPacket, IpPacketError, IpPrefix, IpReassembler,
    LeaseError, LeaseExpiry, LeasePolicy, MAX_CONFIG_UPDATE_SIZE, MAX_CONTROL_SIZE, MAX_GROUPS,
    MAX_IP_CONFIG_SIZE,
};
pub use mux::{
    Mux, MuxError, MuxEvent, MuxLimits, Priority, RecvState, Role, SendState, StreamId, StreamState,
};
pub use params::{AuthMethodParam, Extension, Param, ParamsError, Profile, Service, SessionParams};
pub use record::{Record, RecordError, RecordType, records};
#[cfg(feature = "crypto")]
pub use secure::{
    DatagramRecord, OpenJob, OpenedBuffer, OpenedRecord, RecordCipher, ReplayWindow, SealJob,
    SecureError,
};
pub use service::{
    CapabilitiesRequest, DeliveryMode, ExtensionRequest, ExtensionResponse, GroupFilter, Host,
    IpFamily, IpGroup, IpRequest, IpResponse, MAX_UDP_PAYLOAD_SIZE, Request, Response,
    ResponseStatus, ServiceError, ServiceId, ServiceRequest, TcpRequest, UdpCapsuleReader,
    UdpRequest, UdpResponse, encode_udp_capsule,
};
#[cfg(feature = "crypto")]
pub use session::{
    ClientAuth, ClientConfig, DatagramError, ReceiveJob, ReceivedRecord, RetrySettings,
    ServerConfig, Session, SessionError, SessionEvent, SessionState, Transmit, TransportError,
};
pub use socket::{
    PortRange, Protocol, SocketRule, SocketRuleError, SocketRules, SocketTarget, Target,
};
pub use varint::{
    DecodeError as VarIntDecodeError, EncodeError as VarIntEncodeError, MAX as VARINT_MAX,
};
