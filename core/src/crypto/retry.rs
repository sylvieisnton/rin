use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const RETRY_COOKIE_LENGTH: usize = 8 + 32;
pub const DEFAULT_RETRY_COOKIE_LIFETIME: u64 = 30;
pub const RETRY_CLOCK_TOLERANCE: u64 = 30;

const COOKIE_LABEL: &[u8] = b"rin-retry-cookie-v1";

pub fn issue_retry_cookie(
    secret: &[u8],
    address: &[u8],
    retry_nonce: &[u8; 32],
    now: u64,
) -> Result<Vec<u8>, RetryCookieError> {
    let mut cookie = Vec::with_capacity(RETRY_COOKIE_LENGTH);
    cookie.extend_from_slice(&now.to_be_bytes());
    cookie.extend_from_slice(&cookie_tag(secret, address, retry_nonce, now)?);
    Ok(cookie)
}

pub fn verify_retry_cookie(
    secret: &[u8],
    address: &[u8],
    retry_nonce: &[u8; 32],
    now: u64,
    max_age: u64,
    cookie: &[u8],
) -> Result<(), RetryCookieError> {
    if cookie.len() != RETRY_COOKIE_LENGTH {
        return Err(RetryCookieError::Malformed);
    }
    let (timestamp, tag) = cookie.split_at(8);
    let timestamp = u64::from_be_bytes(timestamp.try_into().expect("checked length"));
    if timestamp > now.saturating_add(RETRY_CLOCK_TOLERANCE) {
        return Err(RetryCookieError::FromFuture);
    }
    if now.saturating_sub(timestamp) > max_age {
        return Err(RetryCookieError::Expired);
    }

    let mut mac = new_mac(secret)?;
    update_mac(&mut mac, address, retry_nonce, timestamp);
    mac.verify_slice(tag).map_err(|_| RetryCookieError::Invalid)
}

fn cookie_tag(
    secret: &[u8],
    address: &[u8],
    retry_nonce: &[u8; 32],
    timestamp: u64,
) -> Result<[u8; 32], RetryCookieError> {
    let mut mac = new_mac(secret)?;
    update_mac(&mut mac, address, retry_nonce, timestamp);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn new_mac(secret: &[u8]) -> Result<Hmac<Sha256>, RetryCookieError> {
    Hmac::<Sha256>::new_from_slice(secret).map_err(|_| RetryCookieError::InvalidKey)
}

fn update_mac(mac: &mut Hmac<Sha256>, address: &[u8], retry_nonce: &[u8; 32], timestamp: u64) {
    mac.update(COOKIE_LABEL);
    mac.update(&(address.len() as u64).to_be_bytes());
    mac.update(address);
    mac.update(retry_nonce);
    mac.update(&timestamp.to_be_bytes());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryCookieError {
    InvalidKey,
    Malformed,
    Expired,
    FromFuture,
    Invalid,
}
