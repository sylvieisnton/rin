use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::{CryptoError, ed25519_verify};

pub const MAX_TOKEN_SIZE: usize = 4096;
pub const MAX_TOKEN_PAYLOAD_SIZE: usize = 4096;

const DUPLICATE_KEY: &str = "duplicate object key";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TokenClaims {
    pub ver: u64,
    #[serde(default)]
    pub issuer: Option<String>,
    pub audience: String,
    pub expiry: u64,
    #[serde(default)]
    pub before: Option<u64>,
    #[serde(default)]
    pub issued: Option<u64>,
    #[serde(default)]
    pub json_tid: Option<String>,
    #[serde(default)]
    pub confirmation: Option<String>,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub ip: Option<Vec<String>>,
    #[serde(default)]
    pub extensions: Option<Value>,
    #[serde(default)]
    pub limits: Option<Value>,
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
    TooLarge { size: usize },
    Malformed,
    InvalidBase64,
    PayloadTooLarge { size: usize },
    InvalidJson,
    DuplicateKey,
    InvalidHeader,
    InvalidPayload,
    InvalidClaim { claim: &'static str },
    UnsupportedVersion { version: u64 },
    InvalidSignatureLength { len: usize },
    Crypto(CryptoError),
}

impl From<CryptoError> for TokenError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

fn parse_json(input: &[u8]) -> Result<Value, TokenError> {
    let value: NoDuplicateValue = serde_json::from_slice(input).map_err(|error| {
        if error.to_string().contains(DUPLICATE_KEY) {
            TokenError::DuplicateKey
        } else {
            TokenError::InvalidJson
        }
    })?;
    Ok(value.0)
}

struct NoDuplicateValue(Value);

impl<'de> Deserialize<'de> for NoDuplicateValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDuplicateVisitor)
    }
}

struct NoDuplicateVisitor;

impl<'de> Visitor<'de> for NoDuplicateVisitor {
    type Value = NoDuplicateValue;

    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::from(value)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::from(value)))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(NoDuplicateValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::String(value)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        NoDuplicateValue::deserialize(deserializer)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateValue(Value::Null))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element::<NoDuplicateValue>()? {
            values.push(value.0);
        }
        Ok(NoDuplicateValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            let value = map.next_value::<NoDuplicateValue>()?;
            object.insert(key, value.0);
        }
        Ok(NoDuplicateValue(Value::Object(object)))
    }
}
