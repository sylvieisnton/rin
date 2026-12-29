// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use btls::error::ErrorStack;
use rin_core::crypto::token::TokenError;
use rin_core::{DiscoveryError, SocketRuleError};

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
            Self::InvalidRule { error } => write!(formatter, "invalid allow rule: {error:?}"),
            Self::InvalidLease => formatter.write_str("lease names must be exact and non-empty"),
            Self::Token(error) => write!(formatter, "token error: {error:?}"),
            Self::InvalidCertificate { path } => {
                write!(formatter, "{} holds no certificate", path.display())
            }
            Self::TlsSetup(error) => write!(formatter, "tls setup failed: {error}"),
            Self::Tls(error) => write!(formatter, "tls handshake failed: {error}"),
            Self::TlsTimeout => formatter.write_str("tls handshake timed out"),
            Self::Http(error) => write!(formatter, "http connection failed: {error}"),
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
        }
    }
}

impl std::error::Error for ServerError {}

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

impl From<hyper::Error> for ServerError {
    fn from(error: hyper::Error) -> Self {
        Self::Http(error)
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
