// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use rin_core::{
    CarrierShape, DiscoveryProfile, PaddingMode, ProfileId, ShapingConfig, SocketRules, Target,
    TimingMode,
};
use serde::Deserialize;

use crate::discovery::DISCOVERY_PATH;
use crate::error::ServerError;
use crate::gateway::{GatewayConfig, RawGateway};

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
    pub stream_listen: Option<SocketAddr>,
    pub webtransport_listen: Option<SocketAddr>,
    pub webrtc_listen: Option<SocketAddr>,
    pub webrtc_candidate: Option<IpAddr>,
    pub server_name: Option<String>,
    pub websocket_path: Option<String>,
    pub allowed_origins: Vec<String>,
    pub allow_anonymous: bool,
    pub revoked_tokens: Vec<String>,
    pub allowed_destinations: SocketRules,
    pub shaping: ShapingConfig,
    pub(crate) gateway: Option<GatewayConfig>,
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
    stream_listen: Option<SocketAddr>,
    webtransport_listen: Option<SocketAddr>,
    webrtc_listen: Option<SocketAddr>,
    webrtc_candidate: Option<IpAddr>,
    server_name: Option<String>,
    websocket_path: Option<String>,
    #[serde(default)]
    allowed_origins: Vec<String>,
    #[serde(default)]
    allow_anonymous: bool,
    #[serde(default)]
    revoked_tokens: Vec<String>,
    #[serde(default)]
    allowed_destinations: Vec<String>,
    shaping: Option<RawShaping>,
    gateway: Option<RawGateway>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawPadding {
    Exact,
    Bounded,
    Adaptive,
    None,
    Shape,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawTiming {
    None,
    Coalesce,
    Jitter,
    Imitate,
    Shape,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShaping {
    padding: RawPadding,
    timing: RawTiming,
    quantum: Option<u16>,
    max_delay_ms: Option<u16>,
    cover_interval_ms: Option<u32>,
    max_cover_rate: Option<u32>,
    cover_budget: Option<u64>,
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
        if raw.server_name.as_ref().is_some_and(|name| {
            name.is_empty() || name.bytes().any(|byte| byte.is_ascii_uppercase())
        }) {
            return Err(ServerError::InvalidField {
                field: "server_name",
            });
        }
        if raw.websocket_path.as_deref().is_some_and(|path| {
            !path.starts_with('/')
                || path.starts_with("//")
                || path == DISCOVERY_PATH
                || !path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        }) {
            return Err(ServerError::InvalidField {
                field: "websocket_path",
            });
        }
        check_webrtc(
            raw.webrtc_listen,
            raw.webrtc_candidate,
            &raw.discovery.endpoints,
        )?;
        check_profiles(
            &raw.discovery.profiles,
            raw.server_name.as_deref(),
            raw.websocket_path.as_deref(),
        )?;
        let shaping = match raw.shaping {
            Some(shaping) => shaping.validate()?,
            None => ShapingConfig {
                profile: ProfileId::HTTPS_WS,
                ..ShapingConfig::default()
            },
        };
        Ok(Self {
            listen: raw.listen,
            audience: raw.audience,
            identity_key_file: directory.join(raw.identity_key_file),
            token_signing_key_file: directory.join(raw.token_signing_key_file),
            token_key_file: directory.join(raw.token_key_file),
            certificate_file: directory.join(raw.certificate_file),
            private_key_file: directory.join(raw.private_key_file),
            discovery: raw.discovery.validate(directory)?,
            stream_listen: raw.stream_listen,
            webtransport_listen: raw.webtransport_listen,
            webrtc_listen: raw.webrtc_listen,
            webrtc_candidate: raw.webrtc_candidate,
            server_name: raw.server_name,
            websocket_path: raw.websocket_path,
            allowed_origins: raw.allowed_origins,
            allow_anonymous: raw.allow_anonymous,
            revoked_tokens: raw.revoked_tokens,
            allowed_destinations: parse_destinations(&raw.allowed_destinations)?,
            shaping,
            gateway: raw.gateway.map(RawGateway::validate).transpose()?,
        })
    }
}

impl RawShaping {
    fn validate(self) -> Result<ShapingConfig, ServerError> {
        let defaults = ShapingConfig::default();
        let shaping = ShapingConfig {
            profile: ProfileId::HTTPS_WS,
            padding: match self.padding {
                RawPadding::Exact => PaddingMode::Exact,
                RawPadding::Bounded => PaddingMode::Bounded,
                RawPadding::Adaptive => PaddingMode::Adaptive,
                RawPadding::None => PaddingMode::None,
                RawPadding::Shape => PaddingMode::Shape,
            },
            timing: match self.timing {
                RawTiming::None => TimingMode::None,
                RawTiming::Coalesce => TimingMode::Coalesce,
                RawTiming::Jitter => TimingMode::Jitter,
                RawTiming::Imitate => TimingMode::Imitate,
                RawTiming::Shape => TimingMode::Shape,
            },
            quantum: self.quantum.unwrap_or(defaults.quantum),
            max_delay_ms: self.max_delay_ms.unwrap_or(defaults.max_delay_ms),
            cover_interval_ms: self.cover_interval_ms.unwrap_or(defaults.cover_interval_ms),
            max_cover_rate: self.max_cover_rate.unwrap_or(defaults.max_cover_rate),
            cover_budget: self.cover_budget.unwrap_or(defaults.cover_budget),
            ..defaults
        };
        shaping
            .validate()
            .map_err(|_| ServerError::InvalidField { field: "shaping" })?;
        Ok(shaping)
    }
}

fn parse_destinations(rules: &[String]) -> Result<SocketRules, ServerError> {
    let rules = SocketRules::parse(rules).map_err(|error| ServerError::InvalidRule { error })?;
    let named = rules
        .rules()
        .iter()
        .any(|rule| matches!(rule.target, Target::Hostname(_) | Target::Any));
    if named {
        return Err(ServerError::InvalidField {
            field: "allowed_destinations",
        });
    }
    Ok(rules)
}

fn check_webrtc(
    listen: Option<SocketAddr>,
    candidate: Option<IpAddr>,
    endpoints: &BTreeMap<String, String>,
) -> Result<(), ServerError> {
    let invalid = |field| Err(ServerError::InvalidField { field });
    let (listen, candidate) = match (listen, candidate) {
        (None, None) => return Ok(()),
        (Some(listen), Some(candidate)) => (listen, candidate),
        (None, Some(_)) => return invalid("webrtc_listen"),
        (Some(_), None) => return invalid("webrtc_candidate"),
    };
    if listen.port() == 0 {
        return invalid("webrtc_listen");
    }
    if candidate.is_unspecified()
        || candidate.is_multicast()
        || candidate.is_ipv4() != listen.is_ipv4()
    {
        return invalid("webrtc_candidate");
    }
    if !endpoints.contains_key("webrtc") {
        return invalid("endpoints");
    }
    Ok(())
}

fn check_profiles(
    profiles: &[RawProfile],
    server_name: Option<&str>,
    websocket_path: Option<&str>,
) -> Result<(), ServerError> {
    let invalid = || ServerError::InvalidField { field: "profiles" };
    if profiles.is_empty() {
        return Ok(());
    }
    let server_name = server_name.ok_or(ServerError::InvalidField {
        field: "server_name",
    })?;
    for profile in profiles {
        let id = [
            ProfileId::HTTPS_WS,
            ProfileId::H2_STREAM,
            ProfileId::QUIC_WEBTRANSPORT,
        ]
        .into_iter()
        .find(|id| id.get() == profile.id)
        .ok_or_else(invalid)?;
        let repeated = profiles
            .iter()
            .filter(|other| other.id == profile.id)
            .count()
            > 1;
        let shadowed = id == ProfileId::HTTPS_WS && websocket_path == Some(profile.path.as_str());
        if repeated || shadowed || profile.path == DISCOVERY_PATH {
            return Err(invalid());
        }
        CarrierShape::new(
            id,
            Some(&profile.path),
            server_name,
            profile.subprotocol.as_deref(),
            &[],
        )
        .map_err(|_| invalid())?;
    }
    Ok(())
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
