// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use rin_core::crypto::token::MAX_TOKEN_SIZE;
use rin_core::crypto::{ed25519_public, x25519_public};
use rin_core::discovery::MANDATORY_CIPHER_SUITE;
use rin_core::{
    DISCOVERY_MEDIA_TYPE, DISCOVERY_PROTOCOL, Discovery, MAX_DISCOVERY_SIZE, SIGNATURE_HEADER,
};
use serde::{Deserialize, Serialize};

use crate::config::{Config, read_limited};
use crate::credentials::Credentials;
use crate::error::ServerError;

pub const DISCOVERY_PATH: &str = "/.well-known/rin";
const MAX_STATE_SIZE: usize = MAX_DISCOVERY_SIZE * 2;
const PUBLISH_RETRY_SECONDS: u64 = 10;

pub struct Published {
    body: Bytes,
    signature: HeaderValue,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
}

impl Published {
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    const fn is_valid(&self, now: u64) -> bool {
        now >= self.issued_at && now < self.expires_at
    }

    const fn is_fresh(&self, now: u64) -> bool {
        now >= self.issued_at && now - self.issued_at < (self.expires_at - self.issued_at) / 2
    }
}

struct State {
    published: Arc<Published>,
    retry_at: u64,
}

pub struct Publisher {
    signer: Signer,
    state_file: PathBuf,
    state: Mutex<State>,
}

struct Signer {
    template: Discovery,
    identity_key: [u8; 32],
    lifetime: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawState {
    signature: String,
    body: String,
}

impl Publisher {
    pub fn check(config: &Config, credentials: &Credentials) -> Result<(), ServerError> {
        Signer::new(config, credentials).sign(None, unix_time()?)?;
        Ok(())
    }

    pub fn open(config: &Config, credentials: &Credentials) -> Result<Self, ServerError> {
        let signer = Signer::new(config, credentials);
        let state_file = config.discovery.state_file.clone();
        let now = unix_time()?;
        let published = match load_state(&state_file)? {
            Some(stored) => {
                let (stored, document) = stored.decode(&state_file)?;
                match signer.reuse(&stored, &document, now) {
                    Some(published) => published,
                    None => signer.publish(&state_file, Some(document.sequence), now)?,
                }
            }
            None => signer.publish(&state_file, None, now)?,
        };
        Ok(Self {
            signer,
            state_file,
            state: Mutex::new(State {
                published: Arc::new(published),
                retry_at: 0,
            }),
        })
    }

    pub fn current(&self, now: u64) -> Option<Arc<Published>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.published.is_fresh(now) && now >= state.retry_at {
            let previous = Some(state.published.sequence);
            match self.signer.publish(&self.state_file, previous, now) {
                Ok(published) => state.published = Arc::new(published),
                Err(error) => {
                    eprintln!("rin-server: cannot refresh the discovery document: {error}");
                    state.retry_at = now.saturating_add(PUBLISH_RETRY_SECONDS);
                }
            }
        }
        state
            .published
            .is_valid(now)
            .then(|| state.published.clone())
    }

    pub fn respond<B>(&self, request: &Request<B>) -> Response<Full<Bytes>> {
        let readable = matches!(*request.method(), Method::GET | Method::HEAD);
        let published = if readable && request.uri().path() == DISCOVERY_PATH {
            unix_time().ok().and_then(|now| self.current(now))
        } else {
            None
        };
        let Some(published) = published else {
            let mut response = Response::new(Full::default());
            *response.status_mut() = StatusCode::NOT_FOUND;
            return response;
        };

        let mut response = Response::new(Full::new(published.body.clone()));
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(DISCOVERY_MEDIA_TYPE));
        if let Ok(name) = HeaderName::from_bytes(SIGNATURE_HEADER.as_bytes()) {
            headers.insert(name, published.signature.clone());
        }
        response
    }
}

impl Signer {
    fn new(config: &Config, credentials: &Credentials) -> Self {
        let settings = &config.discovery;
        Self {
            template: Discovery {
                protocol: DISCOVERY_PROTOCOL.to_owned(),
                name: settings.name.clone(),
                audience: config.audience.clone(),
                identity_key: ed25519_public(credentials.identity_key()),
                token_key: x25519_public(credentials.token_key()),
                sequence: 0,
                issued_at: 0,
                expires_at: 0,
                endpoints: settings.endpoints.clone(),
                features: Vec::new(),
                cipher_suites: vec![MANDATORY_CIPHER_SUITE],
                max_token_size: Some(MAX_TOKEN_SIZE as u64),
                profiles: settings.profiles.clone(),
            },
            identity_key: *credentials.identity_key(),
            lifetime: settings.lifetime_seconds,
        }
    }

    fn sign(&self, previous: Option<u64>, now: u64) -> Result<(Published, String), ServerError> {
        let sequence = match previous {
            Some(previous) => now.max(
                previous
                    .checked_add(1)
                    .ok_or(ServerError::SequenceExhausted)?,
            ),
            None => now,
        };
        let expires_at = now.checked_add(self.lifetime).ok_or(ServerError::Clock)?;
        let document = Discovery {
            sequence,
            issued_at: now,
            expires_at,
            ..self.template.clone()
        };
        let (body, signature) = document.sign(&self.identity_key)?;
        let published = published(body, &signature, &document)?;
        Ok((published, signature))
    }

    fn publish(
        &self,
        state_file: &Path,
        previous: Option<u64>,
        now: u64,
    ) -> Result<Published, ServerError> {
        let (published, signature) = self.sign(previous, now)?;
        save_state(
            state_file,
            &RawState {
                signature,
                body: URL_SAFE_NO_PAD.encode(&published.body),
            },
        )?;
        Ok(published)
    }

    fn reuse(&self, stored: &StoredDocument, document: &Discovery, now: u64) -> Option<Published> {
        Discovery::verify(&stored.body, &stored.signature, &self.template.identity_key).ok()?;
        let expected = Discovery {
            sequence: document.sequence,
            issued_at: document.issued_at,
            expires_at: document.expires_at,
            ..self.template.clone()
        };
        if expected != *document || document.expires_at - document.issued_at != self.lifetime {
            return None;
        }
        published(stored.body.clone(), &stored.signature, document)
            .ok()
            .filter(|published| published.is_fresh(now))
    }
}

struct StoredDocument {
    body: Vec<u8>,
    signature: String,
}

impl RawState {
    fn decode(self, path: &Path) -> Result<(StoredDocument, Discovery), ServerError> {
        let malformed = || ServerError::MalformedState {
            path: path.to_owned(),
        };
        let body = URL_SAFE_NO_PAD.decode(self.body).map_err(|_| malformed())?;
        let document = Discovery::parse(&body).map_err(|_| malformed())?;
        Ok((
            StoredDocument {
                body,
                signature: self.signature,
            },
            document,
        ))
    }
}

pub(crate) fn unix_time() -> Result<u64, ServerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| ServerError::Clock)
}

fn published(
    body: Vec<u8>,
    signature: &str,
    document: &Discovery,
) -> Result<Published, ServerError> {
    Ok(Published {
        body: Bytes::from(body),
        signature: HeaderValue::from_str(signature)
            .map_err(|_| ServerError::InvalidField { field: "signature" })?,
        sequence: document.sequence,
        issued_at: document.issued_at,
        expires_at: document.expires_at,
    })
}

fn load_state(path: &Path) -> Result<Option<RawState>, ServerError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServerError::Io {
                path: path.to_owned(),
                error,
            });
        }
    };
    let contents = read_limited(file, path, MAX_STATE_SIZE)?;
    serde_json::from_slice(&contents)
        .map(Some)
        .map_err(|_| ServerError::MalformedState {
            path: path.to_owned(),
        })
}

fn save_state(path: &Path, state: &RawState) -> Result<(), ServerError> {
    let io_error = |error| ServerError::Io {
        path: path.to_owned(),
        error,
    };
    let contents = serde_json::to_vec(state).map_err(|_| ServerError::MalformedState {
        path: path.to_owned(),
    })?;

    let mut temporary = OsString::from(path);
    temporary.push(".tmp");
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(io_error(error)),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(io_error)?;
    file.write_all(&contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path))
        .map_err(io_error)?;

    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(io_error)
}
