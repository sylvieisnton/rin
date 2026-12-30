pub(crate) mod json;
pub mod retry;
pub mod token;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::x25519;

pub use token::{Token, TokenClaims, TokenError};

pub const LABEL_AUTH: &[u8] = b"rin-auth-v1";
pub const LABEL_SERVER_HELLO: &[u8] = b"rin-sh-v1";
pub const LABEL_RETRY: &[u8] = b"rin-retry-v1";
pub const LABEL_AUTH_KEY: &[u8] = b"rin auth v1";
pub const LABEL_C2S: &[u8] = b"rin c2s";
pub const LABEL_S2C: &[u8] = b"rin s2c";
pub const AUTH_NONCE: [u8; 12] = [0; 12];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidKey,
    InvalidSignature,
    NonContributory,
    Aead,
    OutputTooLong,
    InvalidFlowId,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::InvalidKey)?;
    hkdf.expand(info, out)
        .map_err(|_| CryptoError::OutputTooLong)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

pub fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

pub fn x25519_shared(private: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let shared = x25519(*private, *peer_public);
    if shared.iter().fold(0u8, |acc, &byte| acc | byte) == 0 {
        Err(CryptoError::NonContributory)
    } else {
        Ok(shared)
    }
}

pub fn ed25519_sign(private: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let signing_key = SigningKey::from_bytes(private);
    signing_key.sign(message).to_bytes()
}

pub fn ed25519_public(private: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(private).verifying_key().to_bytes()
}

pub fn ed25519_verify(
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::InvalidKey)?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub struct AeadKey(LessSafeKey);

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        let key = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self(LessSafeKey::new(key)))
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
        start: usize,
    ) -> Result<(), CryptoError> {
        let plaintext = buffer.get_mut(start..).ok_or(CryptoError::Aead)?;
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                plaintext,
            )
            .map_err(|_| CryptoError::Aead)?;
        buffer.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.0
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), in_out)
            .map(|plaintext| plaintext.len())
            .map_err(|_| CryptoError::Aead)
    }
}

pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = Vec::with_capacity(plaintext.len() + CHACHA20_POLY1305.tag_len());
    buffer.extend_from_slice(plaintext);
    AeadKey::new(key)?.seal_in_place(nonce, aad, &mut buffer, 0)?;
    Ok(buffer)
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = ciphertext.to_vec();
    let length = AeadKey::new(key)?.open_in_place(nonce, aad, &mut buffer)?;
    buffer.truncate(length);
    Ok(buffer)
}

pub fn transcript_hash(ch: &[u8], sh: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ch);
    hasher.update(sh);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSecrets {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeSecrets {
    pub transcript_hash: [u8; 32],
    pub traffic: TrafficSecrets,
}

pub fn derive_traffic_secrets(
    transcript_hash: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Result<TrafficSecrets, CryptoError> {
    let prk = hkdf_extract(transcript_hash, shared_secret);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hkdf_expand(&prk, LABEL_C2S, &mut c2s)?;
    hkdf_expand(&prk, LABEL_S2C, &mut s2c)?;
    Ok(TrafficSecrets { c2s, s2c })
}

pub fn derive_handshake_secrets(
    ch: &[u8],
    sh: &[u8],
    shared_secret: &[u8; 32],
) -> Result<HandshakeSecrets, CryptoError> {
    let transcript_hash = transcript_hash(ch, sh);
    let traffic = derive_traffic_secrets(&transcript_hash, shared_secret)?;
    Ok(HandshakeSecrets {
        transcript_hash,
        traffic,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectionKeys {
    pub generation: u32,
    pub key: [u8; 32],
    pub init_vect: [u8; 12],
    pub next_secret: [u8; 32],
}

pub fn derive_direction_keys(
    secret: &[u8; 32],
    generation: u32,
) -> Result<DirectionKeys, CryptoError> {
    let generation_bytes = generation.to_be_bytes();

    let mut key_info = [0u8; 7];
    key_info[..3].copy_from_slice(b"key");
    key_info[3..].copy_from_slice(&generation_bytes);
    let mut key = [0u8; 32];
    hkdf_expand(secret, &key_info, &mut key)?;

    let mut iv_info = [0u8; 6];
    iv_info[..2].copy_from_slice(b"iv");
    iv_info[2..].copy_from_slice(&generation_bytes);
    let mut init_vect = [0u8; 12];
    hkdf_expand(secret, &iv_info, &mut init_vect)?;

    let mut next_secret = [0u8; 32];
    hkdf_expand(secret, b"next", &mut next_secret)?;

    Ok(DirectionKeys {
        generation,
        key,
        init_vect,
        next_secret,
    })
}

pub fn finished_key(secret: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    hkdf_expand(secret, b"finished", &mut out)?;
    Ok(out)
}

pub fn verify_data(secret: &[u8; 32], transcript_hash: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let finished = finished_key(secret)?;
    hmac_sha256(&finished, transcript_hash)
}

pub fn init_datagram_secret(secret: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    hkdf_expand(secret, b"datagram", &mut out)?;
    Ok(out)
}

pub fn next_datagram_secret(secret: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    hkdf_expand(secret, b"next", &mut out)?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowKeys {
    pub key: [u8; 32],
    pub init_vect: [u8; 12],
}

pub fn flow_keys(datagram_secret: &[u8; 32], flow_id: u64) -> Result<FlowKeys, CryptoError> {
    let mut info = Vec::new();
    info.extend_from_slice(b"flow");
    crate::varint::encode_into(flow_id, &mut info).map_err(|_| CryptoError::InvalidFlowId)?;
    let mut flow_secret = [0u8; 32];
    hkdf_expand(datagram_secret, &info, &mut flow_secret)?;

    let mut key = [0u8; 32];
    hkdf_expand(&flow_secret, b"key", &mut key)?;
    let mut init_vect = [0u8; 12];
    hkdf_expand(&flow_secret, b"iv", &mut init_vect)?;
    Ok(FlowKeys { key, init_vect })
}

pub fn auth_key(
    shared_secret: &[u8; 32],
    client_nonce: &[u8; 32],
    server_key_id: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_nonce);
    salt[32..].copy_from_slice(server_key_id);
    let prk = hkdf_extract(&salt, shared_secret);
    let mut out = [0u8; 32];
    hkdf_expand(&prk, LABEL_AUTH_KEY, &mut out)?;
    Ok(out)
}

pub fn token_auth_signed_data(token: &[u8], client_pub: &[u8; 32], ch_prefix: &[u8]) -> Vec<u8> {
    let token_hash = sha256(token);
    let prefix_hash = sha256(ch_prefix);
    let mut out = Vec::with_capacity(LABEL_AUTH.len() + 32 + 32 + 32);
    out.extend_from_slice(LABEL_AUTH);
    out.extend_from_slice(&token_hash);
    out.extend_from_slice(client_pub);
    out.extend_from_slice(&prefix_hash);
    out
}

pub fn server_hello_signed_data(ch: &[u8], sh_prefix: &[u8]) -> Vec<u8> {
    let ch_hash = sha256(ch);
    let mut out = Vec::with_capacity(LABEL_SERVER_HELLO.len() + 32 + sh_prefix.len());
    out.extend_from_slice(LABEL_SERVER_HELLO);
    out.extend_from_slice(&ch_hash);
    out.extend_from_slice(sh_prefix);
    out
}

pub fn retry_signed_data(retry_nonce: &[u8; 32], cookie: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LABEL_RETRY.len() + 32 + cookie.len());
    out.extend_from_slice(LABEL_RETRY);
    out.extend_from_slice(retry_nonce);
    out.extend_from_slice(cookie);
    out
}

pub fn encrypt_client_auth(
    auth_key: &[u8; 32],
    ch_prefix: &[u8],
    auth_payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    aead_encrypt(auth_key, &AUTH_NONCE, ch_prefix, auth_payload)
}

pub fn open_client_auth(
    auth_key: &[u8; 32],
    ch_prefix: &[u8],
    auth_ct: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    aead_open(auth_key, &AUTH_NONCE, ch_prefix, auth_ct)
}
