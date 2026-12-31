use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::crypto::json::{self, JsonError};
use crate::crypto::{CryptoError, ed25519_public, ed25519_sign, ed25519_verify};

pub const DISCOVERY_MEDIA_TYPE: &str = "application/rin-discovery+json";
pub const DISCOVERY_PROTOCOL: &str = "rin/1";
pub const SIGNATURE_HEADER: &str = "rin-signature";
pub const MAX_DISCOVERY_SIZE: usize = 65_536;
pub const MAX_PROFILES: usize = 32;
pub const MANDATORY_CIPHER_SUITE: u16 = 1;
const DISCOVERY_SIGNATURE_LABEL: &[u8] = b"rin-discovery-v1";
const DIRECT_TLS_ENDPOINT: &str = "tls";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub protocol: String,
    pub name: Option<String>,
    pub audience: String,
    pub identity_key: [u8; 32],
    pub token_key: [u8; 32],
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub endpoints: BTreeMap<String, String>,
    pub features: Vec<String>,
    pub cipher_suites: Vec<u16>,
    pub max_token_size: Option<u64>,
    pub profiles: Vec<DiscoveryProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryProfile {
    pub id: u8,
    pub path: String,
    pub subprotocol: Option<String>,
}

impl Discovery {
    pub fn parse(body: &[u8]) -> Result<Self, DiscoveryError> {
        if body.len() > MAX_DISCOVERY_SIZE {
            return Err(DiscoveryError::TooLarge { size: body.len() });
        }
        let value = json::parse_no_duplicates(body).map_err(|error| match error {
            JsonError::InvalidJson => DiscoveryError::InvalidJson,
            JsonError::DuplicateKey => DiscoveryError::DuplicateKey,
        })?;
        let raw: RawDiscovery =
            serde_json::from_value(value).map_err(|_| DiscoveryError::InvalidDocument)?;
        raw.validate()
    }

    pub fn sign(&self, identity_private: &[u8; 32]) -> Result<(Vec<u8>, String), DiscoveryError> {
        let body = serde_json::to_vec(&RawDiscovery::from(self))
            .map_err(|_| DiscoveryError::InvalidDocument)?;
        let signature = ed25519_sign(identity_private, &signature_input(&body)?);
        let header = format!("ed25519={}", URL_SAFE_NO_PAD.encode(signature));
        Self::verify(&body, &header, &ed25519_public(identity_private))?;
        Ok((body, header))
    }

    pub fn verify(
        body: &[u8],
        signature_header: &str,
        trusted_identity: &[u8; 32],
    ) -> Result<Self, DiscoveryError> {
        let signature = parse_signature(signature_header)?;
        ed25519_verify(trusted_identity, &signature_input(body)?, &signature)
            .map_err(DiscoveryError::Crypto)?;
        let document = Self::parse(body)?;
        if document.identity_key != *trusted_identity {
            return Err(DiscoveryError::IdentityMismatch);
        }
        Ok(document)
    }

    pub fn validate_at(&self, now: u64) -> Result<(), DiscoveryError> {
        if now < self.issued_at {
            return Err(DiscoveryError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(DiscoveryError::Expired);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedDiscovery {
    origin: String,
    body: Vec<u8>,
    signature: [u8; 64],
    document: Discovery,
}

impl CachedDiscovery {
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    pub fn document(&self) -> &Discovery {
        &self.document
    }
}

#[derive(Debug, Default)]
pub struct DiscoveryCache {
    entries: BTreeMap<String, CachedDiscovery>,
}

impl DiscoveryCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, origin: &str, now: u64) -> Option<&CachedDiscovery> {
        self.entries
            .get(origin)
            .filter(|entry| entry.document.validate_at(now).is_ok())
    }

    pub fn remove(&mut self, origin: &str) -> Option<CachedDiscovery> {
        self.entries.remove(origin)
    }

    pub fn verify_and_store(
        &mut self,
        origin: &str,
        body: &[u8],
        signature_header: &str,
        pinned: Option<&[u8; 32]>,
        now: u64,
    ) -> Result<&Discovery, DiscoveryError> {
        self.store(origin, body, signature_header, pinned, Some(now))
    }

    pub fn restore(
        &mut self,
        origin: &str,
        body: &[u8],
        signature_header: &str,
        pinned: Option<&[u8; 32]>,
    ) -> Result<&Discovery, DiscoveryError> {
        self.store(origin, body, signature_header, pinned, None)
    }

    fn store(
        &mut self,
        origin: &str,
        body: &[u8],
        signature_header: &str,
        pinned: Option<&[u8; 32]>,
        now: Option<u64>,
    ) -> Result<&Discovery, DiscoveryError> {
        validate_origin(origin)?;
        let signature = parse_signature(signature_header)?;
        let cached = self.entries.get(origin);
        let cached_identity = cached.map(|cached| cached.document.identity_key);
        let identity = match (pinned, cached_identity) {
            (Some(pinned), Some(cached)) if *pinned != cached => {
                return Err(DiscoveryError::IdentityMismatch);
            }
            (Some(pinned), _) => *pinned,
            (None, Some(cached)) => cached,
            (None, None) => Discovery::parse(body)?.identity_key,
        };
        ed25519_verify(&identity, &signature_input(body)?, &signature)
            .map_err(DiscoveryError::Crypto)?;
        let document = Discovery::parse(body)?;
        if document.identity_key != identity {
            return Err(DiscoveryError::IdentityMismatch);
        }
        if let Some(now) = now {
            document.validate_at(now)?;
        }
        if let Some(cached) = cached
            && (document.sequence < cached.document.sequence
                || (document.sequence == cached.document.sequence && body != cached.body))
        {
            return Err(DiscoveryError::StaleSequence);
        }
        let entry = self
            .entries
            .entry(origin.to_owned())
            .insert_entry(CachedDiscovery {
                origin: origin.to_owned(),
                body: body.to_vec(),
                signature,
                document,
            });
        Ok(&entry.into_mut().document)
    }
}

#[derive(Serialize, Deserialize)]
struct RawDiscovery {
    protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    audience: String,
    identity_key: String,
    token_key: String,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
    endpoints: BTreeMap<String, String>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    cipher_suites: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_token_size: Option<u64>,
    #[serde(default)]
    profiles: Vec<RawProfile>,
}

#[derive(Serialize, Deserialize)]
struct RawProfile {
    id: u8,
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subprotocol: Option<String>,
}

impl From<&Discovery> for RawDiscovery {
    fn from(document: &Discovery) -> Self {
        Self {
            protocol: document.protocol.clone(),
            name: document.name.clone(),
            audience: document.audience.clone(),
            identity_key: URL_SAFE_NO_PAD.encode(document.identity_key),
            token_key: URL_SAFE_NO_PAD.encode(document.token_key),
            sequence: document.sequence,
            issued_at: document.issued_at,
            expires_at: document.expires_at,
            endpoints: document.endpoints.clone(),
            features: document.features.clone(),
            cipher_suites: document.cipher_suites.clone(),
            max_token_size: document.max_token_size,
            profiles: document
                .profiles
                .iter()
                .map(|profile| RawProfile {
                    id: profile.id,
                    path: profile.path.clone(),
                    subprotocol: profile.subprotocol.clone(),
                })
                .collect(),
        }
    }
}

impl RawDiscovery {
    fn validate(self) -> Result<Discovery, DiscoveryError> {
        if self.protocol != DISCOVERY_PROTOCOL {
            return Err(DiscoveryError::UnsupportedProtocol(self.protocol));
        }
        if self.audience.is_empty() {
            return Err(DiscoveryError::InvalidField("audience"));
        }
        if self.issued_at >= self.expires_at {
            return Err(DiscoveryError::InvalidField("expires_at"));
        }
        let identity_key =
            decode_key(&self.identity_key).ok_or(DiscoveryError::InvalidKey("identity_key"))?;
        let token_key =
            decode_key(&self.token_key).ok_or(DiscoveryError::InvalidKey("token_key"))?;
        if self.endpoints.is_empty() {
            return Err(DiscoveryError::MissingEndpoints);
        }
        for (endpoint, url) in &self.endpoints {
            if endpoint.is_empty() || matches!(endpoint.as_str(), "tcp" | "ws") {
                return Err(DiscoveryError::InsecureEndpoint {
                    endpoint: endpoint.clone(),
                });
            }
            let scheme = match endpoint.as_str() {
                "websocket" => "wss://",
                DIRECT_TLS_ENDPOINT => "tls://",
                _ => "https://",
            };
            let valid = url.strip_prefix(scheme).is_some_and(|rest| {
                if endpoint == DIRECT_TLS_ENDPOINT {
                    return is_host_and_port(rest);
                }
                is_https_url_rest(rest)
            });
            if !valid {
                return Err(DiscoveryError::InsecureEndpoint {
                    endpoint: endpoint.clone(),
                });
            }
        }
        if !self.cipher_suites.is_empty() && !self.cipher_suites.contains(&MANDATORY_CIPHER_SUITE) {
            return Err(DiscoveryError::InvalidCipherSuites);
        }
        if let Some(max) = self.max_token_size
            && !(1..=crate::crypto::token::MAX_TOKEN_SIZE as u64).contains(&max)
        {
            return Err(DiscoveryError::InvalidMaxTokenSize { size: max });
        }
        if self.profiles.len() > MAX_PROFILES {
            return Err(DiscoveryError::TooManyProfiles {
                count: self.profiles.len(),
            });
        }
        let mut profiles = Vec::with_capacity(self.profiles.len());
        for raw in self.profiles {
            if profiles
                .iter()
                .any(|profile: &DiscoveryProfile| profile.id == raw.id)
            {
                return Err(DiscoveryError::DuplicateProfile(raw.id));
            }
            if !raw.path.starts_with('/')
                || raw.path.starts_with("//")
                || raw.path.contains("://")
                || !raw
                    .path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'#' | b'\\'))
            {
                return Err(DiscoveryError::InvalidProfilePath(raw.path));
            }
            profiles.push(DiscoveryProfile {
                id: raw.id,
                path: raw.path,
                subprotocol: raw.subprotocol,
            });
        }
        Ok(Discovery {
            protocol: self.protocol,
            name: self.name,
            audience: self.audience,
            identity_key,
            token_key,
            sequence: self.sequence,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            endpoints: self.endpoints,
            features: self.features,
            cipher_suites: self.cipher_suites,
            max_token_size: self.max_token_size,
            profiles,
        })
    }
}

fn signature_input(body: &[u8]) -> Result<Vec<u8>, DiscoveryError> {
    if body.len() > MAX_DISCOVERY_SIZE {
        return Err(DiscoveryError::TooLarge { size: body.len() });
    }
    let mut input = Vec::with_capacity(DISCOVERY_SIGNATURE_LABEL.len() + body.len());
    input.extend_from_slice(DISCOVERY_SIGNATURE_LABEL);
    input.extend_from_slice(body);
    Ok(input)
}

fn is_host_and_port(authority: &str) -> bool {
    if authority
        .bytes()
        .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return false;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    if host.is_empty()
        || port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return false;
    }
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return false;
    }
    host.parse::<std::net::Ipv4Addr>().is_ok() || crate::socket::valid_hostname(host)
}

fn is_https_url_rest(rest: &str) -> bool {
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_graphic()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty()
}

fn decode_key(input: &str) -> Option<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD.decode(input).ok()?;
    bytes.try_into().ok()
}

fn parse_signature(header: &str) -> Result<[u8; 64], DiscoveryError> {
    let encoded = header
        .trim()
        .strip_prefix("ed25519=")
        .ok_or(DiscoveryError::UnsupportedSignature)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| DiscoveryError::UnsupportedSignature)?;
    bytes
        .try_into()
        .map_err(|_| DiscoveryError::UnsupportedSignature)
}

fn validate_origin(origin: &str) -> Result<(), DiscoveryError> {
    let rest = origin
        .strip_prefix("https://")
        .ok_or(DiscoveryError::InsecureOrigin)?;
    if rest.is_empty() || rest.contains('/') {
        return Err(DiscoveryError::InsecureOrigin);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    TooLarge { size: usize },
    InvalidJson,
    DuplicateKey,
    InvalidDocument,
    UnsupportedProtocol(String),
    InvalidField(&'static str),
    InvalidKey(&'static str),
    MissingEndpoints,
    InsecureEndpoint { endpoint: String },
    InvalidCipherSuites,
    InvalidMaxTokenSize { size: u64 },
    TooManyProfiles { count: usize },
    DuplicateProfile(u8),
    InvalidProfilePath(String),
    InsecureOrigin,
    UnsupportedSignature,
    IdentityMismatch,
    NotYetValid,
    Expired,
    StaleSequence,
    Crypto(CryptoError),
}
