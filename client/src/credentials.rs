// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rin_core::ClientAuth;
use rin_core::crypto::token::{MAX_TOKEN_SIZE, Token};

use crate::config::AuthConfig;
use crate::error::ClientError;

const MAX_SECRET_SIZE: usize = MAX_TOKEN_SIZE + 16;
const SHARED_MODE_BITS: u32 = 0o077;

pub fn load_credentials(auth: &AuthConfig) -> Result<ClientAuth, ClientError> {
    let (token_file, signing_key_file) = match auth {
        AuthConfig::Anonymous => return Ok(ClientAuth::None),
        AuthConfig::Token {
            token_file,
            signing_key_file,
        } => (token_file, signing_key_file),
    };

    let token = read_secret(token_file)?;
    let token = token.trim_ascii();
    Token::parse(token).map_err(ClientError::InvalidToken)?;

    let signing_key = URL_SAFE_NO_PAD
        .decode(read_secret(signing_key_file)?.trim_ascii())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ClientError::InvalidKey {
            field: "signing_key_file",
        })?;

    Ok(ClientAuth::Token {
        token: token.to_vec(),
        signing_key,
    })
}

fn read_secret(path: &Path) -> Result<Vec<u8>, ClientError> {
    let io_error = |error| ClientError::Io {
        path: path.to_owned(),
        error,
    };
    let file = File::open(path).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() || metadata.permissions().mode() & SHARED_MODE_BITS != 0 {
        return Err(ClientError::InsecureSecret {
            path: path.to_owned(),
        });
    }

    let mut secret = Vec::new();
    file.take(MAX_SECRET_SIZE as u64 + 1)
        .read_to_end(&mut secret)
        .map_err(io_error)?;
    if secret.len() > MAX_SECRET_SIZE {
        return Err(ClientError::SecretTooLarge {
            path: path.to_owned(),
        });
    }
    Ok(secret)
}
