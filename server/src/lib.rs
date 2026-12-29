// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![deny(unsafe_code)]

mod admission;
mod camouflage;
mod carrier;
pub mod config;
pub mod credentials;
pub mod discovery;
pub mod error;
mod gateway;
pub mod listener;
mod policy;
mod services;
mod session;
pub mod tls;
pub mod token;

pub use config::{
    Config, DiscoverySettings, MAX_CONFIG_SIZE, MAX_DISCOVERY_LIFETIME, MIN_DISCOVERY_LIFETIME,
};
pub use credentials::Credentials;
pub use discovery::{DISCOVERY_PATH, Published, Publisher};
pub use error::ServerError;
pub use listener::{CONNECTION_TIMEOUT, HEADER_TIMEOUT, MAX_CONNECTIONS, Relay, SHUTDOWN_TIMEOUT};
pub use tls::{HANDSHAKE_TIMEOUT, TlsServer};
pub use token::{Grant, MAX_GRANT_SIZE};
