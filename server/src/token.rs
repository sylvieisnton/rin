// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use btls::rand::rand_bytes;
use rin_core::SocketRules;
use rin_core::crypto::token::{TokenClaims, confirmation_thumbprint};
use serde::Deserialize;

use crate::config::{Config, read_bounded};
use crate::credentials::load_key;
use crate::error::ServerError;

pub const MAX_GRANT_SIZE: usize = 65_536;
const TOKEN_ID_LENGTH: usize = 16;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub client_key: String,
    pub lifetime_seconds: u64,
    pub allow: Option<Vec<String>>,
    pub ip: Option<Vec<String>>,
}

impl Grant {
    pub fn load(path: &Path) -> Result<Self, ServerError> {
        let body = read_bounded(path, MAX_GRANT_SIZE)?;
        serde_json::from_slice(&body).map_err(ServerError::MalformedGrant)
    }

    pub fn issue(&self, config: &Config, now: u64) -> Result<Vec<u8>, ServerError> {
        let client_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&self.client_key)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ServerError::InvalidClientKey)?;
        let expiry = now
            .checked_add(self.lifetime_seconds)
            .filter(|expiry| *expiry > now)
            .ok_or(ServerError::InvalidField {
                field: "lifetime_seconds",
            })?;
        if let Some(allow) = &self.allow {
            SocketRules::parse(allow).map_err(|error| ServerError::InvalidRule { error })?;
        }
        if self
            .ip
            .iter()
            .flatten()
            .any(|lease| lease.is_empty() || lease.contains('*'))
        {
            return Err(ServerError::InvalidLease);
        }

        let mut token_id = [0; TOKEN_ID_LENGTH];
        rand_bytes(&mut token_id).map_err(ServerError::Random)?;
        let claims = TokenClaims {
            ver: 1,
            issuer: None,
            audience: config.audience.clone(),
            expiry,
            before: None,
            issued: Some(now),
            json_tid: Some(URL_SAFE_NO_PAD.encode(token_id)),
            confirmation: Some(confirmation_thumbprint(&client_key)),
            allow: self.allow.clone(),
            ip: self.ip.clone(),
            extensions: None,
            limits: None,
        };
        Ok(claims.issue(&load_key(&config.token_signing_key_file)?)?)
    }
}
