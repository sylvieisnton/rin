// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rin_core::DiscoveryProfile;
use serde::Deserialize;

use crate::error::ServerError;

pub const MAX_CONFIG_SIZE: usize = 65_536;
pub const MIN_DISCOVERY_LIFETIME: u64 = 60;
pub const MAX_DISCOVERY_LIFETIME: u64 = 31 * 24 * 60 * 60;
const ENDPOINT_NAMES: [&str; 5] = ["websocket", "tls", "http2", "webtransport", "webrtc"];

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub audience: String,
    pub identity_key_file: PathBuf,
    pub token_signing_key_file: PathBuf,
    pub token_key_file: PathBuf,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub discovery: DiscoverySettings,
}

#[derive(Debug, Clone)]
pub struct DiscoverySettings {
    pub name: Option<String>,
    pub lifetime_seconds: u64,
    pub state_file: PathBuf,
    pub endpoints: BTreeMap<String, String>,
    pub profiles: Vec<DiscoveryProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: SocketAddr,
    audience: String,
    identity_key_file: PathBuf,
    token_signing_key_file: PathBuf,
    token_key_file: PathBuf,
    certificate_file: PathBuf,
    private_key_file: PathBuf,
    discovery: RawDiscoverySettings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDiscoverySettings {
    name: Option<String>,
    lifetime_seconds: u64,
    state_file: PathBuf,
    endpoints: BTreeMap<String, String>,
    #[serde(default)]
    profiles: Vec<RawProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    id: u8,
    path: String,
    subprotocol: Option<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ServerError> {
        let body = read_bounded(path, MAX_CONFIG_SIZE)?;
        let directory = path.parent().unwrap_or_else(|| Path::new(""));
        Self::parse(&body, directory)
    }

    pub fn parse(body: &[u8], directory: &Path) -> Result<Self, ServerError> {
        let raw: RawConfig = serde_json::from_slice(body).map_err(ServerError::MalformedConfig)?;
        if raw.audience.is_empty() {
            return Err(ServerError::InvalidField { field: "audience" });
        }
        Ok(Self {
            listen: raw.listen,
            audience: raw.audience,
            identity_key_file: directory.join(raw.identity_key_file),
            token_signing_key_file: directory.join(raw.token_signing_key_file),
            token_key_file: directory.join(raw.token_key_file),
            certificate_file: directory.join(raw.certificate_file),
            private_key_file: directory.join(raw.private_key_file),
            discovery: raw.discovery.validate(directory)?,
        })
    }
}

impl RawDiscoverySettings {
    fn validate(self, directory: &Path) -> Result<DiscoverySettings, ServerError> {
        if !(MIN_DISCOVERY_LIFETIME..=MAX_DISCOVERY_LIFETIME).contains(&self.lifetime_seconds) {
            return Err(ServerError::InvalidField {
                field: "lifetime_seconds",
            });
        }
        if !self
            .endpoints
            .keys()
            .all(|name| ENDPOINT_NAMES.contains(&name.as_str()))
        {
            return Err(ServerError::InvalidField { field: "endpoints" });
        }
        Ok(DiscoverySettings {
            name: self.name,
            lifetime_seconds: self.lifetime_seconds,
            state_file: directory.join(self.state_file),
            endpoints: self.endpoints,
            profiles: self
                .profiles
                .into_iter()
                .map(|profile| DiscoveryProfile {
                    id: profile.id,
                    path: profile.path,
                    subprotocol: profile.subprotocol,
                })
                .collect(),
        })
    }
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, ServerError> {
    let file = File::open(path).map_err(|error| ServerError::Io {
        path: path.to_owned(),
        error,
    })?;
    read_limited(file, path, limit)
}

pub(crate) fn read_limited(file: File, path: &Path, limit: usize) -> Result<Vec<u8>, ServerError> {
    let mut contents = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(|error| ServerError::Io {
            path: path.to_owned(),
            error,
        })?;
    if contents.len() > limit {
        return Err(ServerError::FileTooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    Ok(contents)
}
