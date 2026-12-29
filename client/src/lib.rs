// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

#![deny(unsafe_code)]

pub mod config;
pub mod error;

pub use config::{
    AuthConfig, CarrierKind, Config, Endpoint, MAX_CONFIG_SIZE, ProfileSettings, Scheme, Trust,
    VpnConfig,
};
pub use error::ClientError;
