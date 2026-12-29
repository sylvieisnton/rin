// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::fmt;
use std::io;
use std::path::PathBuf;

use rin_core::{ShapingError, WebSocketError};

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
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } => Some(error),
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
