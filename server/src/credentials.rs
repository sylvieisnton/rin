// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::config::{Config, read_limited};
use crate::error::ServerError;

const MAX_SECRET_SIZE: usize = 65_536;
const SHARED_MODE_BITS: u32 = 0o077;

pub struct Credentials {
    identity_key: [u8; 32],
    token_signing_key: [u8; 32],
    token_key: [u8; 32],
}

impl Credentials {
    pub fn load(config: &Config) -> Result<Self, ServerError> {
        let identity_key = load_key(&config.identity_key_file)?;
        let token_signing_key = load_key(&config.token_signing_key_file)?;
        let token_key = load_key(&config.token_key_file)?;
        if identity_key == token_signing_key
            || identity_key == token_key
            || token_signing_key == token_key
        {
            return Err(ServerError::ReusedKey);
        }
        Ok(Self {
            identity_key,
            token_signing_key,
            token_key,
        })
    }

    pub const fn identity_key(&self) -> &[u8; 32] {
        &self.identity_key
    }

    pub const fn token_signing_key(&self) -> &[u8; 32] {
        &self.token_signing_key
    }

    pub const fn token_key(&self) -> &[u8; 32] {
        &self.token_key
    }
}

pub(crate) fn load_key(path: &Path) -> Result<[u8; 32], ServerError> {
    URL_SAFE_NO_PAD
        .decode(read_secret(path)?.trim_ascii())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| ServerError::InvalidKey {
            path: path.to_owned(),
        })
}

pub(crate) fn read_secret(path: &Path) -> Result<Vec<u8>, ServerError> {
    let io_error = |error| ServerError::Io {
        path: path.to_owned(),
        error,
    };
    let file = File::open(path).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() || metadata.permissions().mode() & SHARED_MODE_BITS != 0 {
        return Err(ServerError::InsecureSecret {
            path: path.to_owned(),
        });
    }
    read_limited(file, path, MAX_SECRET_SIZE)
}
