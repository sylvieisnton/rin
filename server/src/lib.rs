// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![deny(unsafe_code)]

mod admission;
mod camouflage;
mod carrier;
pub mod config;
pub mod credentials;
pub mod daemon;
pub mod discovery;
pub mod error;
mod gateway;
mod https;
pub mod listener;
mod policy;
mod quic;
mod rtc;
mod services;
mod session;
mod steer;
pub mod tls;
pub mod token;
mod worker;

pub use config::{
    Config, DiscoverySettings, MAX_CONFIG_SIZE, MAX_DISCOVERY_LIFETIME, MIN_DISCOVERY_LIFETIME,
};
pub use credentials::Credentials;
pub use daemon::{DaemonError, UNIT_NAME};
pub use discovery::{DISCOVERY_PATH, Published, Publisher};
pub use error::ServerError;
pub use listener::{CONNECTION_TIMEOUT, HEADER_TIMEOUT, MAX_CONNECTIONS, Relay, SHUTDOWN_TIMEOUT};
pub use tls::{HANDSHAKE_TIMEOUT, TlsServer};
pub use token::{Grant, MAX_GRANT_SIZE};
