use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::Value;

use super::json::{JsonError, parse_no_duplicates};
use super::{CryptoError, ed25519_verify, sha256};

pub const MAX_TOKEN_SIZE: usize = 4096;
pub const MAX_TOKEN_PAYLOAD_SIZE: usize = 4096;
pub const MAX_CLOCK_SKEW: u64 = 30;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TokenClaims {
    pub ver: u64,
    #[serde(default, rename = "iss")]
    pub issuer: Option<String>,
    #[serde(rename = "aud")]
    pub audience: String,
    #[serde(rename = "exp")]
    pub expiry: u64,
    #[serde(default, rename = "nbf")]
    pub before: Option<u64>,
    #[serde(default, rename = "iat")]
    pub issued: Option<u64>,
    #[serde(default, rename = "jti")]
    pub json_tid: Option<String>,
    #[serde(default, rename = "cnf")]
    pub confirmation: Option<String>,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub ip: Option<Vec<String>>,
    #[serde(default, rename = "ext")]
    pub extensions: Option<Value>,
    #[serde(default)]
    pub limits: Option<Value>,
}

impl TokenClaims {
    pub fn validate_audience(&self, audience: &str) -> Result<(), TokenError> {
        if self.audience == audience {
            Ok(())
        } else {
            Err(TokenError::AudienceMismatch)
        }
    }

    pub fn validate_time(&self, now: u64) -> Result<(), TokenError> {
        if now >= self.expiry {
            return Err(TokenError::Expired {
                now,
                expiry: self.expiry,
            });
        }
        for (claim, value) in [("nbf", self.before), ("iat", self.issued)] {
            if let Some(value) = value
                && value > now.saturating_add(MAX_CLOCK_SKEW)
            {
                return Err(TokenError::NotYetValid {
                    claim,
                    now,
                    not_before: value,
                });
            }
        }
        Ok(())
    }

    pub fn validate_confirmation(&self, client_public: &[u8; 32]) -> Result<(), TokenError> {
        let confirmation = self
            .confirmation
            .as_deref()
            .ok_or(TokenError::MissingConfirmation)?;
        let decoded = decode_base64url(confirmation).ok_or(TokenError::InvalidConfirmation)?;
        if decoded == sha256(client_public) {
            Ok(())
        } else {
            Err(TokenError::InvalidConfirmation)
        }
    }
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .ok()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token<'a> {
    signed_data: &'a [u8],
    signature: [u8; 64],
    claims: TokenClaims,
}

impl<'a> Token<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, TokenError> {
        if input.len() > MAX_TOKEN_SIZE {
            return Err(TokenError::TooLarge { size: input.len() });
        }

        let mut parts = input.split(|byte| *byte == b'.');
        let header_segment = parts.next().ok_or(TokenError::Malformed)?;
        let payload_segment = parts.next().ok_or(TokenError::Malformed)?;
        let signature_segment = parts.next().ok_or(TokenError::Malformed)?;
        if parts.next().is_some()
            || header_segment.is_empty()
            || payload_segment.is_empty()
            || signature_segment.is_empty()
        {
            return Err(TokenError::Malformed);
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_segment)
            .map_err(|_| TokenError::InvalidBase64)?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_segment)
            .map_err(|_| TokenError::InvalidBase64)?;
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(signature_segment)
            .map_err(|_| TokenError::InvalidBase64)?;

        if payload_bytes.len() > MAX_TOKEN_PAYLOAD_SIZE {
            return Err(TokenError::PayloadTooLarge {
                size: payload_bytes.len(),
            });
        }

        let header_value = parse_json(&header_bytes)?;
        if !header_value.is_object() {
            return Err(TokenError::InvalidHeader);
        }
        let header: TokenHeader =
            serde_json::from_value(header_value).map_err(|_| TokenError::InvalidHeader)?;
        if header.alg != "EdDSA" || header.typ != "RIN" {
            return Err(TokenError::InvalidHeader);
        }

        let payload_value = parse_json(&payload_bytes)?;
        if !payload_value.is_object() {
            return Err(TokenError::InvalidPayload);
        }
        let claims: TokenClaims =
            serde_json::from_value(payload_value).map_err(|_| TokenError::InvalidPayload)?;
        if claims.ver != 1 {
            return Err(TokenError::UnsupportedVersion {
                version: claims.ver,
            });
        }
        if claims
            .extensions
            .as_ref()
            .is_some_and(|value| !value.is_object())
        {
            return Err(TokenError::InvalidClaim { claim: "ext" });
        }
        if claims
            .limits
            .as_ref()
            .is_some_and(|value| !value.is_object())
        {
            return Err(TokenError::InvalidClaim { claim: "limits" });
        }

        let signature: [u8; 64] = signature_bytes.as_slice().try_into().map_err(|_| {
            TokenError::InvalidSignatureLength {
                len: signature_bytes.len(),
            }
        })?;

        let signed_len = header_segment.len() + 1 + payload_segment.len();
        Ok(Self {
            signed_data: &input[..signed_len],
            signature,
            claims,
        })
    }

    pub fn claims(&self) -> &TokenClaims {
        &self.claims
    }

    pub fn signed_data(&self) -> &'a [u8] {
        self.signed_data
    }

    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<(), TokenError> {
        ed25519_verify(public_key, self.signed_data, &self.signature).map_err(TokenError::Crypto)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    TooLarge {
        size: usize,
    },
    Malformed,
    InvalidBase64,
    PayloadTooLarge {
        size: usize,
    },
    InvalidJson,
    DuplicateKey,
    InvalidHeader,
    InvalidPayload,
    InvalidClaim {
        claim: &'static str,
    },
    UnsupportedVersion {
        version: u64,
    },
    InvalidSignatureLength {
        len: usize,
    },
    Expired {
        now: u64,
        expiry: u64,
    },
    NotYetValid {
        claim: &'static str,
        now: u64,
        not_before: u64,
    },
    AudienceMismatch,
    MissingConfirmation,
    InvalidConfirmation,
    Crypto(CryptoError),
}

impl From<CryptoError> for TokenError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

fn parse_json(input: &[u8]) -> Result<Value, TokenError> {
    parse_no_duplicates(input).map_err(|error| match error {
        JsonError::InvalidJson => TokenError::InvalidJson,
        JsonError::DuplicateKey => TokenError::DuplicateKey,
    })
}
