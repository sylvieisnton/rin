use crate::codec::Reader;
use crate::crypto::retry::{RetryCookieError, verify_retry_cookie};
use crate::crypto::token::{Token, TokenClaims, TokenError};
use crate::crypto::{
    CryptoError, auth_key, ed25519_verify, open_client_auth, sha256, token_auth_signed_data,
    x25519_shared,
};
use crate::error::ErrorCode;
use crate::handshake::{AuthMethod, ClientHello};

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy<'a> {
    pub secret: &'a [u8],
    pub address: &'a [u8],
    pub max_age: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ServerAuthConfig<'a> {
    pub identity_key: [u8; 32],
    pub token_verify_key: [u8; 32],
    pub token_private_key: [u8; 32],
    pub audience: &'a str,
    pub now: u64,
    pub allow_anonymous: bool,
    pub retry: Option<RetryPolicy<'a>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum VerifiedClient {
    Anonymous,
    Token {
        client_public: [u8; 32],
        claims: Box<TokenClaims>,
    },
}

impl ServerAuthConfig<'_> {
    pub fn verify(&self, hello: &ClientHello<'_>) -> Result<VerifiedClient, ServerAuthError> {
        if hello.server_key_id != sha256(&self.identity_key) {
            return Err(ServerAuthError::ServerKeyIdMismatch);
        }

        let verified = match hello.auth_method {
            AuthMethod::None => {
                if !self.allow_anonymous {
                    return Err(ServerAuthError::AnonymousNotPermitted);
                }
                VerifiedClient::Anonymous
            }
            AuthMethod::Pake => return Err(ServerAuthError::UnsupportedAuthMethod),
            AuthMethod::Token => {
                let (client_public, claims) = self.verify_token(hello)?;
                VerifiedClient::Token {
                    client_public,
                    claims: Box::new(claims),
                }
            }
        };

        self.verify_retry(hello)?;
        Ok(verified)
    }

    fn verify_token(
        &self,
        hello: &ClientHello<'_>,
    ) -> Result<([u8; 32], TokenClaims), ServerAuthError> {
        if hello.auth_ct.is_empty() {
            return Err(ServerAuthError::DecryptionFailed);
        }
        let shared = x25519_shared(&self.token_private_key, &hello.client_eph)
            .map_err(|_| ServerAuthError::DecryptionFailed)?;
        let key = auth_key(&shared, &hello.client_nonce, &hello.server_key_id)
            .map_err(|_| ServerAuthError::DecryptionFailed)?;
        let prefix = hello
            .prefix()
            .map_err(|_| ServerAuthError::MalformedPayload)?;
        let payload = open_client_auth(&key, &prefix, hello.auth_ct)
            .map_err(|_| ServerAuthError::DecryptionFailed)?;

        let mut reader = Reader::new(&payload);
        let token_bytes = reader
            .read_bytes()
            .map_err(|_| ServerAuthError::MalformedPayload)?;
        let client_public: [u8; 32] = reader
            .read_exact(32)
            .map_err(|_| ServerAuthError::MalformedPayload)?
            .try_into()
            .expect("exact length");
        let client_signature: [u8; 64] = reader
            .read_exact(64)
            .map_err(|_| ServerAuthError::MalformedPayload)?
            .try_into()
            .expect("exact length");
        if !reader.is_empty() {
            return Err(ServerAuthError::MalformedPayload);
        }

        let token = Token::parse(token_bytes).map_err(ServerAuthError::Token)?;
        token
            .verify(&self.token_verify_key)
            .map_err(ServerAuthError::Token)?;
        let claims = token.claims();
        claims
            .validate_audience(self.audience)
            .map_err(ServerAuthError::Token)?;
        claims
            .validate_time(self.now)
            .map_err(ServerAuthError::Token)?;
        claims
            .validate_confirmation(&client_public)
            .map_err(ServerAuthError::Token)?;

        let signed_data = token_auth_signed_data(token_bytes, &client_public, &prefix);
        ed25519_verify(&client_public, &signed_data, &client_signature)
            .map_err(|_| ServerAuthError::ClientSignature)?;

        Ok((client_public, token.claims().clone()))
    }

    fn verify_retry(&self, hello: &ClientHello<'_>) -> Result<(), ServerAuthError> {
        match self.retry {
            None => {
                if !hello.cookie.is_empty() || hello.retry_nonce != [0; 32] {
                    return Err(ServerAuthError::UnexpectedRetry);
                }
                Ok(())
            }
            Some(policy) => {
                if hello.cookie.is_empty() {
                    return Err(ServerAuthError::MissingRetryCookie);
                }
                verify_retry_cookie(
                    policy.secret,
                    policy.address,
                    &hello.retry_nonce,
                    self.now,
                    policy.max_age,
                    hello.cookie,
                )
                .map_err(ServerAuthError::Retry)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerAuthError {
    ServerKeyIdMismatch,
    DecryptionFailed,
    MalformedPayload,
    UnsupportedAuthMethod,
    AnonymousNotPermitted,
    ClientSignature,
    MissingRetryCookie,
    UnexpectedRetry,
    Token(TokenError),
    Retry(RetryCookieError),
    Crypto(CryptoError),
}

impl ServerAuthError {
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::UnsupportedAuthMethod => ErrorCode::UNSUPPORTED,
            _ => ErrorCode::AUTHENTICATION_FAILED,
        }
    }
}
