use crate::error::ErrorCode;

use super::CarrierError;

pub const DEFAULT_SUBPROTOCOL: &str = "rin/1";
pub const WEBSOCKET_CLOSE_NORMAL: u16 = 1000;
pub const WEBSOCKET_CLOSE_PROTOCOL_ERROR: u16 = 1002;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprotocolPolicy {
    primary: String,
    fallbacks: Vec<String>,
}

impl Default for SubprotocolPolicy {
    fn default() -> Self {
        Self {
            primary: DEFAULT_SUBPROTOCOL.to_owned(),
            fallbacks: Vec::new(),
        }
    }
}

impl SubprotocolPolicy {
    pub fn new(primary: &str) -> Result<Self, WebSocketError> {
        Ok(Self {
            primary: validate_token(primary)?,
            fallbacks: Vec::new(),
        })
    }

    pub fn with_fallback(mut self, fallback: &str) -> Result<Self, WebSocketError> {
        self.fallbacks.push(validate_token(fallback)?);
        Ok(self)
    }

    pub fn primary(&self) -> &str {
        &self.primary
    }

    pub fn select<'a>(
        &self,
        header_values: impl IntoIterator<Item = &'a str>,
    ) -> Result<&str, WebSocketError> {
        let offered: Vec<&str> = header_values.into_iter().flat_map(list_entries).collect();
        std::iter::once(&self.primary)
            .chain(&self.fallbacks)
            .map(String::as_str)
            .find(|candidate| offered.contains(candidate))
            .ok_or(WebSocketError::SubprotocolNotOffered)
    }

    pub fn verify_selected(&self, selected: Option<&str>) -> Result<(), WebSocketError> {
        let selected = selected.ok_or(WebSocketError::SubprotocolMissing)?;
        if self.primary == selected || self.fallbacks.iter().any(|entry| entry == selected) {
            return Ok(());
        }
        Err(WebSocketError::SubprotocolMismatch)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSocketMessageKind {
    Binary,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSocketError {
    InvalidSubprotocol,
    SubprotocolNotOffered,
    SubprotocolMissing,
    SubprotocolMismatch,
    ExtensionNegotiated,
    TextMessage,
}

impl WebSocketError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::InvalidSubprotocol
            | Self::SubprotocolNotOffered
            | Self::SubprotocolMissing
            | Self::SubprotocolMismatch
            | Self::ExtensionNegotiated => ErrorCode::UNSUPPORTED,
            Self::TextMessage => ErrorCode::PROTOCOL,
        }
    }
}

pub fn verify_extensions<'a>(
    negotiated_header_values: impl IntoIterator<Item = &'a str>,
) -> Result<(), WebSocketError> {
    if negotiated_header_values
        .into_iter()
        .flat_map(list_entries)
        .next()
        .is_some()
    {
        return Err(WebSocketError::ExtensionNegotiated);
    }
    Ok(())
}

pub const fn verify_message_kind(kind: WebSocketMessageKind) -> Result<(), WebSocketError> {
    match kind {
        WebSocketMessageKind::Binary => Ok(()),
        WebSocketMessageKind::Text => Err(WebSocketError::TextMessage),
    }
}

pub const fn websocket_close_code(framing_error: Option<CarrierError>) -> u16 {
    match framing_error {
        None => WEBSOCKET_CLOSE_NORMAL,
        Some(_) => WEBSOCKET_CLOSE_PROTOCOL_ERROR,
    }
}

fn list_entries(header_value: &str) -> impl Iterator<Item = &str> {
    header_value
        .split(',')
        .map(|entry| entry.trim_matches([' ', '\t']))
        .filter(|entry| !entry.is_empty())
}

fn validate_token(token: &str) -> Result<String, WebSocketError> {
    let is_token_byte =
        |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-./^_`|~".contains(&byte);
    if token.is_empty() || !token.bytes().all(is_token_byte) {
        return Err(WebSocketError::InvalidSubprotocol);
    }
    Ok(token.to_owned())
}
