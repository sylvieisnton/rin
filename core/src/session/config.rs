use crate::mux::MuxLimits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuth {
    None,
    Token {
        token: Vec<u8>,
        signing_key: [u8; 32],
    },
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_identity: [u8; 32],
    pub server_token_key: [u8; 32],
    pub client_nonce: [u8; 32],
    pub client_eph_private: [u8; 32],
    pub auth: ClientAuth,
    pub params: Vec<u8>,
    pub version_min: u16,
    pub version_max: u16,
    pub cipher_suite: u16,
    pub mux_limits: MuxLimits,
    pub idle_timeout_ms: u32,
}

#[derive(Debug, Clone)]
pub struct RetrySettings {
    pub secret: Vec<u8>,
    pub address: Vec<u8>,
    pub max_age: u64,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub identity_private: [u8; 32],
    pub token_private_key: [u8; 32],
    pub token_verify_key: [u8; 32],
    pub audience: String,
    pub allow_anonymous: bool,
    pub retry: Option<RetrySettings>,
    pub server_nonce: [u8; 32],
    pub server_eph_private: [u8; 32],
    pub params: Vec<u8>,
    pub version: u16,
    pub cipher_suite: u16,
    pub mux_limits: MuxLimits,
    pub idle_timeout_ms: u32,
    pub now: u64,
}
