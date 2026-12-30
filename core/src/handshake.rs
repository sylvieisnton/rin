use crate::codec::{ReadError, Reader, pairs};
use crate::error::ErrorCode;
use crate::record::RecordType;
use crate::varint::{self, EncodeError};

pub const MAX_HANDSHAKE: usize = 16_384;
pub const MAX_PARAMETERS: usize = 16_384;
pub const MAX_REASON: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    None,
    Token,
    Pake,
}

impl AuthMethod {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Token),
            2 => Some(Self::Pake),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Token => 1,
            Self::Pake => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello<'a> {
    pub version_min: u16,
    pub version_max: u16,
    pub cipher_suite: u16,
    pub client_nonce: [u8; 32],
    pub client_eph: [u8; 32],
    pub server_key_id: [u8; 32],
    pub auth_method: AuthMethod,
    pub retry_nonce: [u8; 32],
    pub cookie: &'a [u8],
    pub params: &'a [u8],
    pub auth_ct: &'a [u8],
}

impl<'a> ClientHello<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, HandshakeError> {
        check_size(input)?;
        let mut reader = Reader::new(input);
        let version_min = read_u16(&mut reader)?;
        let version_max = read_u16(&mut reader)?;
        if version_min > version_max {
            return Err(HandshakeError::InvalidVersionRange {
                min: version_min,
                max: version_max,
            });
        }
        let cipher_suite = read_u16(&mut reader)?;
        let client_nonce = read_array::<32>(&mut reader)?;
        let client_eph = read_array::<32>(&mut reader)?;
        let server_key_id = read_array::<32>(&mut reader)?;
        let method = reader.read_u8()?;
        let auth_method =
            AuthMethod::from_u8(method).ok_or(HandshakeError::UnknownAuthMethod { method })?;
        let retry_nonce = read_array::<32>(&mut reader)?;
        let cookie = reader.read_bytes()?;
        let params = reader.read_bytes()?;
        validate_params(params)?;
        let auth_ct = reader.read_bytes()?;
        expect_end(&reader)?;
        if auth_method == AuthMethod::None && !auth_ct.is_empty() {
            return Err(HandshakeError::UnexpectedAuthCiphertext);
        }
        Ok(Self {
            version_min,
            version_max,
            cipher_suite,
            client_nonce,
            client_eph,
            server_key_id,
            auth_method,
            retry_nonce,
            cookie,
            params,
            auth_ct,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encode_prefix(out)?;
        put_bytes(out, self.auth_ct)
    }

    pub fn prefix(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        self.encode_prefix(&mut out)?;
        Ok(out)
    }

    pub fn encode_prefix(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.version_min.to_be_bytes());
        out.extend_from_slice(&self.version_max.to_be_bytes());
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.client_eph);
        out.extend_from_slice(&self.server_key_id);
        out.push(self.auth_method.to_u8());
        out.extend_from_slice(&self.retry_nonce);
        put_bytes(out, self.cookie)?;
        put_bytes(out, self.params)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHello<'a> {
    pub version: u16,
    pub cipher_suite: u16,
    pub server_nonce: [u8; 32],
    pub server_eph: [u8; 32],
    pub status: ErrorCode,
    pub params: &'a [u8],
    pub server_sig: [u8; 64],
}

impl<'a> ServerHello<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, HandshakeError> {
        check_size(input)?;
        let mut reader = Reader::new(input);
        let version = read_u16(&mut reader)?;
        let cipher_suite = read_u16(&mut reader)?;
        let server_nonce = read_array::<32>(&mut reader)?;
        let server_eph = read_array::<32>(&mut reader)?;
        let status = ErrorCode::from_wire(reader.read_varint()?);
        let params = reader.read_bytes()?;
        validate_params(params)?;
        let server_sig = read_array::<64>(&mut reader)?;
        expect_end(&reader)?;
        if status != ErrorCode::NONE && server_eph != [0u8; 32] {
            return Err(HandshakeError::NonzeroServerEphOnError);
        }
        Ok(Self {
            version,
            cipher_suite,
            server_nonce,
            server_eph,
            status,
            params,
            server_sig,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encode_prefix(out)?;
        out.extend_from_slice(&self.server_sig);
        Ok(())
    }

    pub fn prefix(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        self.encode_prefix(&mut out)?;
        Ok(out)
    }

    pub fn encode_prefix(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.server_eph);
        varint::encode_into(self.status.to_wire(), out)?;
        put_bytes(out, self.params)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retry<'a> {
    pub retry_nonce: [u8; 32],
    pub cookie: &'a [u8],
    pub server_sig: [u8; 64],
}

impl<'a> Retry<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, HandshakeError> {
        check_size(input)?;
        let mut reader = Reader::new(input);
        let retry_nonce = read_array::<32>(&mut reader)?;
        let cookie = reader.read_bytes()?;
        let server_sig = read_array::<64>(&mut reader)?;
        expect_end(&reader)?;
        Ok(Self {
            retry_nonce,
            cookie,
            server_sig,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.retry_nonce);
        put_bytes(out, self.cookie)?;
        out.extend_from_slice(&self.server_sig);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeClose<'a> {
    pub code: ErrorCode,
    pub reason: &'a [u8],
}

impl<'a> HandshakeClose<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, HandshakeError> {
        check_size(input)?;
        let mut reader = Reader::new(input);
        let code = ErrorCode::from_wire(reader.read_varint()?);
        let reason = reader.read_bytes()?;
        expect_end(&reader)?;
        if reason.len() > MAX_REASON {
            return Err(HandshakeError::ReasonTooLarge { size: reason.len() });
        }
        if core::str::from_utf8(reason).is_err() {
            return Err(HandshakeError::InvalidReasonUtf8);
        }
        Ok(Self { code, reason })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.reason.len() > MAX_REASON || core::str::from_utf8(self.reason).is_err() {
            return Err(EncodeError::ValueTooLarge);
        }
        varint::encode_into(self.code.to_wire(), out)?;
        put_bytes(out, self.reason)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake<'a> {
    ClientHello(ClientHello<'a>),
    ServerHello(ServerHello<'a>),
    Retry(Retry<'a>),
    HandshakeClose(HandshakeClose<'a>),
}

impl<'a> Handshake<'a> {
    pub fn parse(ty: RecordType, body: &'a [u8]) -> Result<Self, HandshakeError> {
        match ty.to_u8() {
            0x01 => ClientHello::parse(body).map(Self::ClientHello),
            0x02 => ServerHello::parse(body).map(Self::ServerHello),
            0x06 => Retry::parse(body).map(Self::Retry),
            0x07 => HandshakeClose::parse(body).map(Self::HandshakeClose),
            ty => Err(HandshakeError::UnsupportedRecordType { ty }),
        }
    }

    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::ClientHello(_) => RecordType::CLIENT_HELLO,
            Self::ServerHello(_) => RecordType::SERVER_HELLO,
            Self::Retry(_) => RecordType::RETRY,
            Self::HandshakeClose(_) => RecordType::HANDSHAKE_CLOSE,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::ClientHello(message) => message.encode(out),
            Self::ServerHello(message) => message.encode(out),
            Self::Retry(message) => message.encode(out),
            Self::HandshakeClose(message) => message.encode(out),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    Truncated,
    NonCanonicalVarint,
    ExceedsLimit,
    TrailingBytes,
    MessageTooLarge { size: usize },
    ParamsTooLarge { size: usize },
    ReasonTooLarge { size: usize },
    InvalidReasonUtf8,
    InvalidVersionRange { min: u16, max: u16 },
    UnknownAuthMethod { method: u8 },
    UnexpectedAuthCiphertext,
    NonzeroServerEphOnError,
    MalformedParams(ReadError),
    UnsupportedRecordType { ty: u8 },
}

impl HandshakeError {
    pub const fn code(self) -> Option<ErrorCode> {
        match self {
            Self::InvalidVersionRange { .. } => Some(ErrorCode::VERSION_NEGOTIATION_FAILED),
            _ => None,
        }
    }
}

impl From<ReadError> for HandshakeError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Truncated => Self::Truncated,
            ReadError::NonCanonicalVarint => Self::NonCanonicalVarint,
            ReadError::ExceedsLimit => Self::ExceedsLimit,
        }
    }
}

fn check_size(input: &[u8]) -> Result<(), HandshakeError> {
    if input.len() > MAX_HANDSHAKE {
        Err(HandshakeError::MessageTooLarge { size: input.len() })
    } else {
        Ok(())
    }
}

fn validate_params(params: &[u8]) -> Result<(), HandshakeError> {
    if params.len() > MAX_PARAMETERS {
        return Err(HandshakeError::ParamsTooLarge { size: params.len() });
    }
    for pair in pairs(params) {
        pair.map_err(HandshakeError::MalformedParams)?;
    }
    Ok(())
}

fn expect_end(reader: &Reader<'_>) -> Result<(), HandshakeError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(HandshakeError::TrailingBytes)
    }
}

fn read_u16(reader: &mut Reader<'_>) -> Result<u16, HandshakeError> {
    let bytes = reader.read_exact(2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_array<const N: usize>(reader: &mut Reader<'_>) -> Result<[u8; N], HandshakeError> {
    let bytes = reader.read_exact(N)?;
    let mut array = [0u8; N];
    array.copy_from_slice(bytes);
    Ok(array)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EncodeError> {
    varint::encode_into(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}
