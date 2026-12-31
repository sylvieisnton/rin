// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use btls::error::ErrorStack;
use rin_core::crypto::token::TokenError;
use rin_core::{CarrierError, DiscoveryError, ErrorCode, SessionError, SocketRuleError};

use crate::daemon::DaemonError;

#[derive(Debug)]
pub enum ServerError {
    Io {
        path: PathBuf,
        error: io::Error,
    },
    FileTooLarge {
        path: PathBuf,
        limit: usize,
    },
    MalformedConfig(serde_json::Error),
    MalformedGrant(serde_json::Error),
    InvalidField {
        field: &'static str,
    },
    InsecureSecret {
        path: PathBuf,
    },
    InvalidKey {
        path: PathBuf,
    },
    ReusedKey,
    InvalidClientKey,
    InvalidRule {
        error: SocketRuleError,
    },
    InvalidLease,
    Token(TokenError),
    InvalidCertificate {
        path: PathBuf,
    },
    TlsSetup(ErrorStack),
    Tls(btls::ssl::Error),
    TlsTimeout,
    Http(hyper::Error),
    Http2(http2::Error),
    Discovery(DiscoveryError),
    MalformedState {
        path: PathBuf,
    },
    SequenceExhausted,
    Clock,
    Random(ErrorStack),
    Bind {
        address: SocketAddr,
        error: io::Error,
    },
    Runtime(io::Error),
    Worker(io::Error),
    Quic(quiche::Error),
    SteeringWorkers,
    SteeringMissing {
        name: &'static str,
    },
    SteeringLoad(aya::EbpfError),
    SteeringMap(aya::maps::MapError),
    SteeringProgram(aya::programs::ProgramError),
    Session(SessionError),
    Carrier(CarrierError),
    Transport(io::Error),
    CarrierClosed,
    CarrierTimeout,
    Rtc(Box<str0m::RtcError>),
    WebSocketFrame,
    ParamsEncoding,
    HandshakeTimeout,
    HandshakeRejected,
    IdleTimeout,
    TokenExpired,
    Host {
        command: String,
        detail: String,
    },
    Tunnel(io::Error),
    InterfaceExists {
        interface: String,
    },
    ForwardingDisabled {
        setting: &'static str,
    },
    ClosedByPeer {
        code: ErrorCode,
    },
    Daemon(DaemonError),
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(formatter, "{}: {error}", path.display()),
            Self::FileTooLarge { path, limit } => {
                write!(formatter, "{} exceeds {limit} bytes", path.display())
            }
            Self::MalformedConfig(error) => write!(formatter, "malformed configuration: {error}"),
            Self::MalformedGrant(error) => write!(formatter, "malformed grant: {error}"),
            Self::InvalidField { field } => write!(formatter, "invalid value for {field}"),
            Self::InsecureSecret { path } => write!(
                formatter,
                "{} must be a regular file with no group or other access",
                path.display()
            ),
            Self::InvalidKey { path } => write!(
                formatter,
                "{} must hold a base64url encoded 32 byte key",
                path.display()
            ),
            Self::ReusedKey => formatter.write_str("server keys must be distinct"),
            Self::InvalidClientKey => {
                formatter.write_str("client_key must be a base64url encoded 32 byte key")
            }
            Self::InvalidRule { error } => write!(formatter, "invalid socket rule: {error:?}"),
            Self::InvalidLease => formatter.write_str("lease names must be exact and non-empty"),
            Self::Token(error) => write!(formatter, "token error: {error:?}"),
            Self::InvalidCertificate { path } => {
                write!(formatter, "{} holds no certificate", path.display())
            }
            Self::TlsSetup(error) => write!(formatter, "tls setup failed: {error}"),
            Self::Tls(error) => write!(formatter, "tls handshake failed: {error}"),
            Self::TlsTimeout => formatter.write_str("tls handshake timed out"),
            Self::Http(error) => write!(formatter, "http connection failed: {error}"),
            Self::Http2(error) => write!(formatter, "http/2 connection failed: {error}"),
            Self::Discovery(error) => write!(formatter, "discovery document error: {error:?}"),
            Self::MalformedState { path } => {
                write!(formatter, "malformed discovery state: {}", path.display())
            }
            Self::SequenceExhausted => formatter.write_str("discovery sequence is exhausted"),
            Self::Clock => formatter.write_str("system clock is out of range"),
            Self::Random(error) => write!(formatter, "random generation failed: {error}"),
            Self::Bind { address, error } => {
                write!(formatter, "cannot listen on {address}: {error}")
            }
            Self::Runtime(error) => write!(formatter, "runtime failed: {error}"),
            Self::Worker(error) => write!(formatter, "cannot start a worker: {error}"),
            Self::Quic(error) => write!(formatter, "quic setup failed: {error}"),
            Self::SteeringWorkers => formatter.write_str("unsupported number of workers"),
            Self::SteeringMissing { name } => {
                write!(formatter, "the steering program has no {name}")
            }
            Self::SteeringLoad(error) => {
                formatter.write_str("cannot load the steering program, which needs CAP_BPF: ")?;
                write_chain(formatter, error)
            }
            Self::SteeringMap(error) => {
                formatter.write_str("steering map failed: ")?;
                write_chain(formatter, error)
            }
            Self::SteeringProgram(error) => {
                formatter
                    .write_str("cannot attach the steering program, which needs CAP_NET_ADMIN: ")?;
                write_chain(formatter, error)
            }
            Self::Session(error) => write!(formatter, "session error: {error:?}"),
            Self::Carrier(error) => write!(formatter, "carrier error: {error:?}"),
            Self::Transport(error) => write!(formatter, "transport failed: {error}"),
            Self::CarrierClosed => formatter.write_str("carrier closed"),
            Self::CarrierTimeout => formatter.write_str("carrier timed out"),
            Self::Rtc(error) => write!(formatter, "webrtc failed: {error}"),
            Self::WebSocketFrame => formatter.write_str("invalid websocket frame"),
            Self::ParamsEncoding => formatter.write_str("session parameters cannot be encoded"),
            Self::HandshakeTimeout => formatter.write_str("handshake timed out"),
            Self::HandshakeRejected => formatter.write_str("handshake rejected"),
            Self::IdleTimeout => formatter.write_str("idle timeout"),
            Self::TokenExpired => formatter.write_str("token expired"),
            Self::Host { command, detail } => write!(formatter, "`{command}` failed: {detail}"),
            Self::Tunnel(error) => write!(formatter, "cannot open the tunnel device: {error}"),
            Self::InterfaceExists { interface } => {
                write!(formatter, "network interface {interface} already exists")
            }
            Self::ForwardingDisabled { setting } => {
                write!(formatter, "the gateway needs {setting}=1")
            }
            Self::ClosedByPeer { code } => write!(formatter, "closed by peer: {code:?}"),
            Self::Daemon(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ServerError {}

fn write_chain(formatter: &mut fmt::Formatter<'_>, error: &dyn std::error::Error) -> fmt::Result {
    write!(formatter, "{error}")?;
    let mut source = error.source();
    while let Some(cause) = source {
        write!(formatter, ": {cause}")?;
        source = cause.source();
    }
    Ok(())
}

impl From<ErrorStack> for ServerError {
    fn from(error: ErrorStack) -> Self {
        Self::TlsSetup(error)
    }
}

impl From<btls::ssl::Error> for ServerError {
    fn from(error: btls::ssl::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<quiche::Error> for ServerError {
    fn from(error: quiche::Error) -> Self {
        Self::Quic(error)
    }
}

impl From<hyper::Error> for ServerError {
    fn from(error: hyper::Error) -> Self {
        Self::Http(error)
    }
}

impl From<http2::Error> for ServerError {
    fn from(error: http2::Error) -> Self {
        Self::Http2(error)
    }
}

impl From<SessionError> for ServerError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<CarrierError> for ServerError {
    fn from(error: CarrierError) -> Self {
        Self::Carrier(error)
    }
}

impl From<DiscoveryError> for ServerError {
    fn from(error: DiscoveryError) -> Self {
        Self::Discovery(error)
    }
}

impl From<TokenError> for ServerError {
    fn from(error: TokenError) -> Self {
        Self::Token(error)
    }
}
