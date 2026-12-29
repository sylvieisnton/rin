// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rin_core::service::{MIN_INTERFACE_MTU, valid_dns_name};
use rin_core::{
    CarrierShape, DeliveryMode, IpPrefix, MAX_GROUPS, PaddingMode, ProfileId, ShapingConfig,
    SubprotocolPolicy, TimingMode,
};
use serde::Deserialize;

use crate::error::ClientError;
use crate::vpn::routes::host_prefix;

pub const MAX_CONFIG_SIZE: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CarrierKind {
    Tls,
    WebSocket,
    Http2,
    WebTransport,
    WebRtc,
}

impl CarrierKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::WebSocket => "websocket",
            Self::Http2 => "http2",
            Self::WebTransport => "webtransport",
            Self::WebRtc => "webrtc",
        }
    }

    pub const fn has_datagrams(self) -> bool {
        matches!(self, Self::WebTransport | Self::WebRtc)
    }

    const fn accepts(self, scheme: Scheme) -> bool {
        match self {
            Self::Tls => matches!(scheme, Scheme::Tls | Scheme::Tcp),
            Self::WebSocket => matches!(scheme, Scheme::Wss | Scheme::Ws),
            Self::Http2 | Self::WebTransport | Self::WebRtc => matches!(scheme, Scheme::Https),
        }
    }
}

impl fmt::Display for CarrierKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Tcp,
    Tls,
    Ws,
    Wss,
    Https,
}

impl Scheme {
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Tls | Self::Wss | Self::Https)
    }

    fn parse(input: &str) -> Option<Self> {
        match input {
            "tcp" => Some(Self::Tcp),
            "tls" => Some(Self::Tls),
            "ws" => Some(Self::Ws),
            "wss" => Some(Self::Wss),
            "https" => Some(Self::Https),
            _ => None,
        }
    }

    const fn default_port(self) -> Option<u16> {
        match self {
            Self::Tcp | Self::Tls => None,
            Self::Ws => Some(80),
            Self::Wss | Self::Https => Some(443),
        }
    }

    const fn has_path(self) -> bool {
        matches!(self, Self::Ws | Self::Wss | Self::Https)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
}

impl Endpoint {
    pub fn parse(input: &str) -> Result<Self, ClientError> {
        Self::split(input).ok_or_else(|| ClientError::InvalidEndpoint {
            endpoint: input.to_owned(),
        })
    }

    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.scheme.default_port() == Some(self.port) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub fn origin(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Tcp => "tcp",
            Scheme::Tls => "tls",
            Scheme::Ws => "ws",
            Scheme::Wss => "wss",
            Scheme::Https => "https",
        };
        format!("{scheme}://{}", self.authority())
    }

    pub fn is_loopback(&self) -> bool {
        self.host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    }

    fn split(input: &str) -> Option<Self> {
        let (scheme, rest) = input.split_once("://")?;
        let scheme = Scheme::parse(scheme)?;
        let path_start = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(path_start);
        if !path.is_empty() && !scheme.has_path() {
            return None;
        }
        if !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'#' | b'\\'))
        {
            return None;
        }

        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (host, port) = bracketed.split_once(']')?;
                host.parse::<Ipv6Addr>().ok()?;
                let port = match port {
                    "" => None,
                    _ => Some(port.strip_prefix(':')?),
                };
                (host, port)
            }
            None => {
                let (host, port) = match authority.split_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (authority, None),
                };
                let valid_host = !host.is_empty()
                    && host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'));
                if !valid_host {
                    return None;
                }
                (host, port)
            }
        };
        let port = match port {
            Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
                port.parse().ok().filter(|port| *port != 0)?
            }
            Some(_) => return None,
            None => scheme.default_port()?,
        };
        let path = if path.is_empty() && scheme.has_path() {
            "/"
        } else {
            path
        };

        Some(Self {
            scheme,
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    Pinned {
        identity_key: [u8; 32],
        token_key: Option<[u8; 32]>,
        discovery: Option<Endpoint>,
    },
    Origin {
        discovery: Endpoint,
    },
}

impl Trust {
    pub const fn discovery(&self) -> Option<&Endpoint> {
        match self {
            Self::Pinned { discovery, .. } => discovery.as_ref(),
            Self::Origin { discovery } => Some(discovery),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthConfig {
    Anonymous,
    Token {
        token_file: PathBuf,
        signing_key_file: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct ProfileSettings {
    pub shaping: ShapingConfig,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnConfig {
    pub lease: String,
    pub delivery: DeliveryMode,
    pub mtu: Option<u16>,
    pub routes: Vec<IpPrefix>,
    pub default_route_ipv4: bool,
    pub default_route_ipv6: bool,
    pub dns_servers: Vec<IpAddr>,
    pub excluded_prefixes: Vec<IpPrefix>,
    pub excluded_domains: Vec<String>,
    pub groups: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub carrier: CarrierKind,
    pub endpoint: Option<Endpoint>,
    pub trust: Trust,
    pub auth: AuthConfig,
    pub profile: Option<ProfileSettings>,
    pub subprotocol: Option<String>,
    pub vpn: Option<VpnConfig>,
    pub ca_file: Option<PathBuf>,
    pub discovery_cache: Option<PathBuf>,
    pub interface: Option<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ClientError> {
        let io_error = |error| ClientError::Io {
            path: path.to_owned(),
            error,
        };
        let mut body = Vec::new();
        File::open(path)
            .map_err(io_error)?
            .take(MAX_CONFIG_SIZE as u64 + 1)
            .read_to_end(&mut body)
            .map_err(io_error)?;
        let directory = path.parent().unwrap_or_else(|| Path::new(""));
        Self::parse(&body, directory)
    }

    pub fn parse(body: &[u8], directory: &Path) -> Result<Self, ClientError> {
        if body.len() > MAX_CONFIG_SIZE {
            return Err(ClientError::ConfigTooLarge {
                limit: MAX_CONFIG_SIZE,
            });
        }
        let raw: RawConfig = serde_json::from_slice(body)?;
        let config = Self {
            carrier: raw.carrier,
            endpoint: raw.endpoint.as_deref().map(Endpoint::parse).transpose()?,
            trust: raw.trust.validate()?,
            auth: raw.auth.resolve(directory),
            profile: raw.profile.map(RawProfile::validate).transpose()?,
            subprotocol: raw.subprotocol,
            vpn: raw.vpn.map(RawVpn::validate).transpose()?,
            ca_file: raw.ca_file.map(|path| directory.join(path)),
            discovery_cache: raw.discovery_cache.map(|path| directory.join(path)),
            interface: raw.interface,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn profile_id(&self) -> ProfileId {
        self.profile
            .as_ref()
            .map_or(ProfileId::NONE, |profile| profile.shaping.profile)
    }

    pub fn check_endpoint(
        &self,
        endpoint: &Endpoint,
        subprotocol: Option<&str>,
    ) -> Result<(), ClientError> {
        if !self.carrier.accepts(endpoint.scheme) {
            return Err(ClientError::SchemeMismatch {
                carrier: self.carrier,
            });
        }
        if !endpoint.scheme.is_encrypted() {
            if self.profile.is_some() {
                return Err(ClientError::PlaintextProfile);
            }
            if !endpoint.is_loopback() {
                return Err(ClientError::PlaintextNotLoopback);
            }
        }
        if let Some(profile) = &self.profile {
            let headers: Vec<(&str, &str)> = profile
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            CarrierShape::new(
                profile.shaping.profile,
                Some(&endpoint.path),
                &endpoint.host,
                subprotocol,
                &headers,
            )?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ClientError> {
        let carrier = self.carrier;
        let profile = self.profile_id();
        let profile_matches = match profile {
            ProfileId::NONE => true,
            ProfileId::HTTPS_WS => carrier == CarrierKind::WebSocket,
            ProfileId::H2_STREAM => carrier == CarrierKind::Http2,
            ProfileId::QUIC_WEBTRANSPORT => carrier == CarrierKind::WebTransport,
            _ => false,
        };
        if !profile_matches {
            return Err(ClientError::ProfileCarrierMismatch { carrier });
        }
        if carrier == CarrierKind::Http2 && profile != ProfileId::H2_STREAM {
            return Err(ClientError::ProfileRequired { carrier });
        }
        if let Some(subprotocol) = &self.subprotocol {
            if carrier != CarrierKind::WebSocket {
                return Err(ClientError::SubprotocolNotApplicable { carrier });
            }
            SubprotocolPolicy::new(subprotocol)?;
        }
        if let Some(vpn) = &self.vpn {
            let available = match vpn.delivery {
                DeliveryMode::Reliable => true,
                DeliveryMode::Auto => carrier != CarrierKind::Http2,
                DeliveryMode::DatagramOnly => carrier.has_datagrams(),
            };
            if !available {
                return Err(ClientError::DeliveryUnavailable { carrier });
            }
        }
        let needs_token_key = matches!(self.auth, AuthConfig::Token { .. })
            && matches!(
                self.trust,
                Trust::Pinned {
                    token_key: None,
                    discovery: None,
                    ..
                }
            );
        if needs_token_key {
            return Err(ClientError::MissingTokenKeySource);
        }
        match &self.endpoint {
            Some(endpoint) => self.check_endpoint(endpoint, self.subprotocol.as_deref()),
            None if self.trust.discovery().is_none() => Err(ClientError::MissingEndpoint),
            None => Ok(()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    carrier: CarrierKind,
    endpoint: Option<String>,
    trust: RawTrust,
    auth: RawAuth,
    profile: Option<RawProfile>,
    subprotocol: Option<String>,
    vpn: Option<RawVpn>,
    ca_file: Option<PathBuf>,
    discovery_cache: Option<PathBuf>,
    interface: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
enum RawTrust {
    Pinned {
        identity_key: String,
        token_key: Option<String>,
        discovery: Option<String>,
    },
    Origin {
        discovery: String,
    },
}

impl RawTrust {
    fn validate(self) -> Result<Trust, ClientError> {
        match self {
            Self::Pinned {
                identity_key,
                token_key,
                discovery,
            } => Ok(Trust::Pinned {
                identity_key: decode_key("identity_key", &identity_key)?,
                token_key: token_key
                    .map(|key| decode_key("token_key", &key))
                    .transpose()?,
                discovery: discovery.as_deref().map(parse_origin).transpose()?,
            }),
            Self::Origin { discovery } => Ok(Trust::Origin {
                discovery: parse_origin(&discovery)?,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "lowercase", deny_unknown_fields)]
enum RawAuth {
    Anonymous {},
    Token {
        token_file: PathBuf,
        signing_key_file: PathBuf,
    },
}

impl RawAuth {
    fn resolve(self, directory: &Path) -> AuthConfig {
        match self {
            Self::Anonymous {} => AuthConfig::Anonymous,
            Self::Token {
                token_file,
                signing_key_file,
            } => AuthConfig::Token {
                token_file: directory.join(token_file),
                signing_key_file: directory.join(signing_key_file),
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawProfileName {
    HttpsWs,
    H2Stream,
    QuicWebtransport,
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
struct RawProfile {
    name: RawProfileName,
    padding: RawPadding,
    timing: RawTiming,
    quantum: Option<u16>,
    max_delay_ms: Option<u16>,
    cover_interval_ms: Option<u32>,
    max_cover_rate: Option<u32>,
    cover_budget: Option<u64>,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

impl RawProfile {
    fn validate(self) -> Result<ProfileSettings, ClientError> {
        let defaults = ShapingConfig::default();
        let shaping = ShapingConfig {
            profile: match self.name {
                RawProfileName::HttpsWs => ProfileId::HTTPS_WS,
                RawProfileName::H2Stream => ProfileId::H2_STREAM,
                RawProfileName::QuicWebtransport => ProfileId::QUIC_WEBTRANSPORT,
            },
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
        shaping.validate()?;
        Ok(ProfileSettings {
            shaping,
            headers: self.headers,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawDelivery {
    Auto,
    Reliable,
    Datagram,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawFamily {
    Ipv4,
    Ipv6,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVpn {
    lease: String,
    delivery: RawDelivery,
    mtu: Option<u16>,
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    default_route: Vec<RawFamily>,
    #[serde(default)]
    dns_servers: Vec<IpAddr>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    groups: Vec<IpAddr>,
}

impl RawVpn {
    fn validate(self) -> Result<VpnConfig, ClientError> {
        if self.lease.is_empty() {
            return Err(ClientError::InvalidLease);
        }
        if let Some(mtu) = self.mtu.filter(|mtu| *mtu < MIN_INTERFACE_MTU) {
            return Err(ClientError::InvalidMtu { mtu });
        }
        let invalid_group = self.groups.iter().find(|group| !group.is_multicast());
        if let Some(group) = invalid_group {
            return Err(ClientError::InvalidGroup { group: *group });
        }
        if self.groups.len() > MAX_GROUPS {
            return Err(ClientError::TooManyGroups { limit: MAX_GROUPS });
        }
        let routed = !self.routes.is_empty() || !self.default_route.is_empty();
        if routed && self.dns_servers.is_empty() {
            return Err(ClientError::MissingResolver);
        }
        let mut excluded_prefixes = Vec::new();
        let mut excluded_domains = Vec::new();
        for entry in self.exclude {
            if entry.contains('/') {
                excluded_prefixes.push(parse_route(&entry)?);
            } else if let Ok(address) = entry.parse() {
                excluded_prefixes.push(host_prefix(address));
            } else if valid_dns_name(&entry)
                && entry
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
            {
                excluded_domains.push(entry);
            } else {
                return Err(ClientError::InvalidExclusion { entry });
            }
        }
        Ok(VpnConfig {
            lease: self.lease,
            delivery: match self.delivery {
                RawDelivery::Auto => DeliveryMode::Auto,
                RawDelivery::Reliable => DeliveryMode::Reliable,
                RawDelivery::Datagram => DeliveryMode::DatagramOnly,
            },
            mtu: self.mtu,
            routes: self
                .routes
                .iter()
                .map(|route| parse_route(route))
                .collect::<Result<_, _>>()?,
            default_route_ipv4: self.default_route.contains(&RawFamily::Ipv4),
            default_route_ipv6: self.default_route.contains(&RawFamily::Ipv6),
            dns_servers: self.dns_servers,
            excluded_prefixes,
            excluded_domains,
            groups: self.groups,
        })
    }
}

fn decode_key(field: &'static str, encoded: &str) -> Result<[u8; 32], ClientError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ClientError::InvalidKey { field })
}

fn parse_origin(origin: &str) -> Result<Endpoint, ClientError> {
    Endpoint::split(origin)
        .filter(|endpoint| endpoint.scheme == Scheme::Https && !origin[8..].contains('/'))
        .ok_or_else(|| ClientError::InvalidDiscoveryOrigin {
            origin: origin.to_owned(),
        })
}

fn parse_route(route: &str) -> Result<IpPrefix, ClientError> {
    let invalid = || ClientError::InvalidRoute {
        route: route.to_owned(),
    };
    let (address, prefix_len) = route.split_once('/').ok_or_else(invalid)?;
    let address: IpAddr = address.parse().map_err(|_| invalid())?;
    let prefix_len: u8 = prefix_len.parse().map_err(|_| invalid())?;
    let (bits, width) = match address {
        IpAddr::V4(address) => (u128::from(u32::from(address)), 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    };
    if prefix_len > width {
        return Err(invalid());
    }
    if prefix_len == 0 {
        return Err(ClientError::ImplicitDefaultRoute {
            route: route.to_owned(),
        });
    }
    if bits.trailing_zeros() < u32::from(width - prefix_len) {
        return Err(invalid());
    }
    Ok(IpPrefix {
        address,
        prefix_len,
        flags: 0,
    })
}
