// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use btls::error::ErrorStack;
use rin_core::crypto::token::TokenError;
use rin_core::{
    CapsuleError, CarrierError, ConfigError, DiscoveryError, ErrorCode, ParamsError, ServiceError,
    SessionError, ShapingError, WebSocketError,
};

use crate::config::CarrierKind;

#[derive(Debug)]
pub enum ClientError {
    Io { path: PathBuf, error: io::Error },
    ConfigTooLarge { limit: usize },
    MalformedConfig(serde_json::Error),
    InvalidKey { field: &'static str },
    InvalidEndpoint { endpoint: String },
    InvalidDiscoveryOrigin { origin: String },
    MissingEndpoint,
    MissingTokenKeySource,
    SchemeMismatch { carrier: CarrierKind },
    PlaintextNotLoopback,
    PlaintextProfile,
    ProfileCarrierMismatch { carrier: CarrierKind },
    ProfileRequired { carrier: CarrierKind },
    SubprotocolNotApplicable { carrier: CarrierKind },
    DeliveryUnavailable { carrier: CarrierKind },
    InvalidLease,
    InvalidMtu { mtu: u16 },
    InvalidRoute { route: String },
    ImplicitDefaultRoute { route: String },
    WebSocket(WebSocketError),
    Shaping(ShapingError),
    InsecureSecret { path: PathBuf },
    SecretTooLarge { path: PathBuf },
    InvalidToken(TokenError),
    Runtime(io::Error),
    Connect { host: String, error: io::Error },
    TlsSetup(ErrorStack),
    Tls(btls::ssl::Error),
    TlsVersion,
    Http(hyper::Error),
    Http2(http2::Error),
    DiscoveryTimeout,
    DiscoveryStatus { status: u16 },
    DiscoveryRedirect,
    DiscoveryMediaType,
    DiscoverySignatureMissing,
    DiscoveryBody,
    Discovery(DiscoveryError),
    MalformedCache { path: PathBuf },
    ProfileNotListed,
    NoDiscoveredEndpoint { carrier: CarrierKind },
    UnsupportedCarrier { carrier: CarrierKind },
    Carrier(CarrierError),
    Transport(io::Error),
    CarrierClosed,
    CarrierTimeout,
    ReservedHeader { name: String },
    InvalidRequest,
    InvalidUpgrade,
    UpgradeRejected { status: u16 },
    WebSocketFrame,
    Http2Unavailable,
    TunnelRejected { status: u16 },
    Quic(quiche::Error),
    Http3(quiche::h3::Error),
    WebTransportUnavailable,
    WebRtc(str0m::RtcError),
    InvalidSignaling,
    Session(SessionError),
    HandshakeTimeout,
    HandshakeRejected { code: ErrorCode },
    MissingFeature { features: u64 },
    MissingService { service: u64 },
    SessionClosed,
    ClosedByPeer { code: ErrorCode },
    IdleTimeout,
    StreamLimit,
    Draining,
    StreamReset { code: ErrorCode },
    ServiceRejected { code: ErrorCode, detail: String },
    Service(ServiceError),
    Params(ParamsError),
    CapabilitiesTooLarge,
    InvalidDestination,
    PayloadTooLarge,
    FlowClosed,
    ListenNotLoopback,
    Local(io::Error),
    NoDefaultInterface,
    MissingVpn,
    InvalidGroup { group: IpAddr },
    TooManyGroups { limit: usize },
    Capsule(CapsuleError),
    UnexpectedControl,
    TunnelTimeout,
    TunnelClosed,
    LeaseExpired,
    DatagramTunnelUnavailable,
    Signal(io::Error),
    InvalidExclusion { entry: String },
    MissingResolver,
    NoUsableResolver,
    IpConfig(ConfigError),
    Tunnel(io::Error),
    HostCommand { command: String, message: String },
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(formatter, "{}: {error}", path.display()),
            Self::ConfigTooLarge { limit } => {
                write!(formatter, "configuration exceeds {limit} bytes")
            }
            Self::MalformedConfig(error) => write!(formatter, "malformed configuration: {error}"),
            Self::InvalidKey { field } => {
                write!(formatter, "{field} is not a base64url 32-byte key")
            }
            Self::InvalidEndpoint { endpoint } => {
                write!(formatter, "invalid endpoint {endpoint:?}")
            }
            Self::InvalidDiscoveryOrigin { origin } => {
                write!(
                    formatter,
                    "discovery origin {origin:?} is not an HTTPS origin"
                )
            }
            Self::MissingEndpoint => {
                formatter.write_str("an endpoint or a discovery origin is required")
            }
            Self::MissingTokenKeySource => formatter
                .write_str("token authentication requires a token key or a discovery origin"),
            Self::SchemeMismatch { carrier } => {
                write!(
                    formatter,
                    "endpoint scheme does not match carrier {carrier}"
                )
            }
            Self::PlaintextNotLoopback => {
                formatter.write_str("plaintext carriers are limited to loopback addresses")
            }
            Self::PlaintextProfile => formatter.write_str("camouflage profiles require TLS"),
            Self::ProfileCarrierMismatch { carrier } => {
                write!(formatter, "profile is not defined for carrier {carrier}")
            }
            Self::ProfileRequired { carrier } => {
                write!(
                    formatter,
                    "carrier {carrier} requires the h2-stream profile"
                )
            }
            Self::SubprotocolNotApplicable { carrier } => {
                write!(formatter, "carrier {carrier} has no subprotocol")
            }
            Self::DeliveryUnavailable { carrier } => {
                write!(
                    formatter,
                    "delivery mode is unavailable on carrier {carrier}"
                )
            }
            Self::InvalidLease => formatter.write_str("lease name is empty"),
            Self::InvalidMtu { mtu } => write!(formatter, "invalid MTU {mtu}"),
            Self::InvalidRoute { route } => write!(formatter, "invalid route {route:?}"),
            Self::ImplicitDefaultRoute { route } => write!(
                formatter,
                "route {route:?} is a default route and must be authorised in default_route"
            ),
            Self::WebSocket(error) => write!(formatter, "invalid subprotocol: {error:?}"),
            Self::Shaping(error) => write!(formatter, "invalid profile: {error:?}"),
            Self::InsecureSecret { path } => write!(
                formatter,
                "{} must be a regular file with no group or other access",
                path.display()
            ),
            Self::SecretTooLarge { path } => {
                write!(formatter, "{} is too large", path.display())
            }
            Self::InvalidToken(error) => write!(formatter, "invalid token: {error:?}"),
            Self::Runtime(error) => write!(formatter, "cannot start the runtime: {error}"),
            Self::Connect { host, error } => {
                write!(formatter, "cannot connect to {host}: {error}")
            }
            Self::TlsSetup(error) => write!(formatter, "TLS setup failed: {error}"),
            Self::Tls(error) => write!(formatter, "TLS handshake failed: {error}"),
            Self::TlsVersion => formatter.write_str("server did not negotiate TLS 1.3"),
            Self::Http(error) => write!(formatter, "HTTP failed: {error}"),
            Self::Http2(error) => write!(formatter, "HTTP/2 failed: {error}"),
            Self::DiscoveryTimeout => formatter.write_str("discovery timed out"),
            Self::DiscoveryStatus { status } => {
                write!(formatter, "discovery returned HTTP status {status}")
            }
            Self::DiscoveryRedirect => formatter.write_str("discovery redirect is not allowed"),
            Self::DiscoveryMediaType => {
                formatter.write_str("discovery response has the wrong media type")
            }
            Self::DiscoverySignatureMissing => {
                formatter.write_str("discovery response needs exactly one signature")
            }
            Self::DiscoveryBody => formatter.write_str("discovery body is too large or truncated"),
            Self::Discovery(DiscoveryError::IdentityMismatch) => formatter
                .write_str("server identity does not match the pinned or cached identity key"),
            Self::Discovery(DiscoveryError::Crypto(_)) => formatter.write_str(
                "discovery signature does not verify with the pinned or cached identity key",
            ),
            Self::Discovery(error) => write!(formatter, "invalid discovery document: {error:?}"),
            Self::MalformedCache { path } => {
                write!(formatter, "malformed discovery cache {}", path.display())
            }
            Self::ProfileNotListed => {
                formatter.write_str("discovery does not list the configured profile")
            }
            Self::NoDiscoveredEndpoint { carrier } => {
                write!(formatter, "discovery has no endpoint for carrier {carrier}")
            }
            Self::UnsupportedCarrier { carrier } => {
                write!(formatter, "carrier {carrier} is not implemented")
            }
            Self::Carrier(error) => write!(formatter, "carrier framing failed: {error:?}"),
            Self::Transport(error) => write!(formatter, "connection failed: {error}"),
            Self::CarrierClosed => formatter.write_str("carrier closed unexpectedly"),
            Self::CarrierTimeout => formatter.write_str("carrier timed out"),
            Self::ReservedHeader { name } => {
                write!(formatter, "header {name:?} cannot be configured")
            }
            Self::InvalidRequest => formatter.write_str("cannot build the carrier request"),
            Self::InvalidUpgrade => formatter.write_str("invalid WebSocket upgrade response"),
            Self::UpgradeRejected { status } => {
                write!(formatter, "WebSocket upgrade returned HTTP status {status}")
            }
            Self::WebSocketFrame => formatter.write_str("invalid WebSocket frame"),
            Self::Http2Unavailable => formatter.write_str("server did not negotiate HTTP/2"),
            Self::TunnelRejected { status } => {
                write!(
                    formatter,
                    "tunnel request was rejected with HTTP status {status}"
                )
            }
            Self::Session(error) => write!(formatter, "session failed: {error:?}"),
            Self::HandshakeTimeout => formatter.write_str("handshake timed out"),
            Self::HandshakeRejected { code } => {
                write!(formatter, "handshake rejected with code {code}")
            }
            Self::MissingFeature { features } => {
                write!(formatter, "server lacks required features {features:#06x}")
            }
            Self::MissingService { service } => {
                write!(formatter, "server lacks required service {service}")
            }
            Self::SessionClosed => formatter.write_str("session is closed"),
            Self::ClosedByPeer { code } => {
                write!(formatter, "server closed the session with code {code}")
            }
            Self::IdleTimeout => formatter.write_str("session idle timeout"),
            Self::StreamLimit => formatter.write_str("stream limit reached"),
            Self::Draining => formatter.write_str("session is draining"),
            Self::StreamReset { code } => write!(formatter, "stream was reset with code {code}"),
            Self::ServiceRejected { code, detail } => {
                write!(
                    formatter,
                    "server rejected the request with code {code}: {detail:?}"
                )
            }
            Self::Service(error) => write!(formatter, "invalid service message: {error:?}"),
            Self::Params(error) => write!(formatter, "invalid parameters: {error:?}"),
            Self::CapabilitiesTooLarge => formatter.write_str("capabilities response is too large"),
            Self::InvalidDestination => formatter.write_str(
                "destination needs a lowercase DNS name or an IP address and a nonzero port",
            ),
            Self::PayloadTooLarge => formatter.write_str("payload is too large"),
            Self::FlowClosed => formatter.write_str("server closed the UDP flow"),
            Self::ListenNotLoopback => {
                formatter.write_str("the local adapter must listen on a loopback address")
            }
            Self::Local(error) => write!(formatter, "local socket failed: {error}"),
            Self::MissingVpn => formatter.write_str("the configuration has no vpn section"),
            Self::InvalidGroup { group } => {
                write!(formatter, "{group} is not a multicast group")
            }
            Self::TooManyGroups { limit } => {
                write!(formatter, "more than {limit} multicast groups")
            }
            Self::Quic(error) => write!(formatter, "QUIC failed: {error}"),
            Self::Http3(error) => write!(formatter, "HTTP/3 failed: {error}"),
            Self::WebTransportUnavailable => {
                formatter.write_str("relay does not offer WebTransport")
            }
            Self::WebRtc(error) => write!(formatter, "WebRTC failed: {error}"),
            Self::InvalidSignaling => formatter.write_str("invalid WebRTC signaling"),
            Self::Capsule(error) => write!(formatter, "invalid tunnel data: {error:?}"),
            Self::UnexpectedControl => {
                formatter.write_str("relay sent a control message meant for the relay")
            }
            Self::TunnelTimeout => formatter.write_str("tunnel setup timed out"),
            Self::TunnelClosed => formatter.write_str("relay closed the tunnel"),
            Self::LeaseExpired => formatter.write_str("the address lease expired"),
            Self::DatagramTunnelUnavailable => {
                formatter.write_str("datagram delivery is not available on this session")
            }
            Self::Signal(error) => write!(formatter, "cannot watch for signals: {error}"),
            Self::NoDefaultInterface => {
                formatter.write_str("no default route found; set interface in the configuration")
            }
            Self::InvalidExclusion { entry } => write!(
                formatter,
                "exclude entry {entry:?} is not an address, a prefix, or a lowercase domain"
            ),
            Self::MissingResolver => {
                formatter.write_str("tunnel routes require at least one entry in dns_servers")
            }
            Self::NoUsableResolver => {
                formatter.write_str("none of the dns_servers can be reached through the tunnel")
            }
            Self::IpConfig(error) => write!(formatter, "invalid IP configuration: {error:?}"),
            Self::Tunnel(error) => write!(formatter, "cannot open the tunnel device: {error}"),
            Self::HostCommand { command, message } => {
                write!(formatter, "`{command}` failed: {message}")
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } | Self::Connect { error, .. } | Self::Local(error) => {
                Some(error)
            }
            Self::Transport(error) | Self::Tunnel(error) => Some(error),
            Self::TlsSetup(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Http(error) => Some(error),
            Self::Http2(error) => Some(error),
            Self::Quic(error) => Some(error),
            Self::Http3(error) => Some(error),
            Self::WebRtc(error) => Some(error),
            Self::MalformedConfig(error) => Some(error),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(error: serde_json::Error) -> Self {
        Self::MalformedConfig(error)
    }
}

impl From<WebSocketError> for ClientError {
    fn from(error: WebSocketError) -> Self {
        Self::WebSocket(error)
    }
}

impl From<ShapingError> for ClientError {
    fn from(error: ShapingError) -> Self {
        Self::Shaping(error)
    }
}

impl From<ErrorStack> for ClientError {
    fn from(error: ErrorStack) -> Self {
        Self::TlsSetup(error)
    }
}

impl From<btls::ssl::Error> for ClientError {
    fn from(error: btls::ssl::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<hyper::Error> for ClientError {
    fn from(error: hyper::Error) -> Self {
        Self::Http(error)
    }
}

impl From<DiscoveryError> for ClientError {
    fn from(error: DiscoveryError) -> Self {
        Self::Discovery(error)
    }
}

impl From<http2::Error> for ClientError {
    fn from(error: http2::Error) -> Self {
        Self::Http2(error)
    }
}

impl From<CarrierError> for ClientError {
    fn from(error: CarrierError) -> Self {
        Self::Carrier(error)
    }
}

impl From<SessionError> for ClientError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<ServiceError> for ClientError {
    fn from(error: ServiceError) -> Self {
        Self::Service(error)
    }
}

impl From<ParamsError> for ClientError {
    fn from(error: ParamsError) -> Self {
        Self::Params(error)
    }
}

impl From<ConfigError> for ClientError {
    fn from(error: ConfigError) -> Self {
        Self::IpConfig(error)
    }
}

impl From<CapsuleError> for ClientError {
    fn from(error: CapsuleError) -> Self {
        Self::Capsule(error)
    }
}

impl From<quiche::Error> for ClientError {
    fn from(error: quiche::Error) -> Self {
        Self::Quic(error)
    }
}

impl From<quiche::h3::Error> for ClientError {
    fn from(error: quiche::h3::Error) -> Self {
        Self::Http3(error)
    }
}

impl From<str0m::RtcError> for ClientError {
    fn from(error: str0m::RtcError) -> Self {
        Self::WebRtc(error)
    }
}
