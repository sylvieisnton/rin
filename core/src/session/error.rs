use crate::auth::ServerAuthError;
use crate::camouflage::ShapingError;
use crate::crypto::CryptoError;
use crate::crypto::retry::RetryCookieError;
use crate::frame::FrameError;
use crate::handshake::HandshakeError;
use crate::mux::MuxError;
use crate::params::ParamsError;
use crate::record::RecordError;
use crate::secure::SecureError;
use crate::varint::EncodeError;

use super::{DatagramError, SessionState};

#[derive(Debug)]
pub enum SessionError {
    WrongRole,
    WrongState { state: SessionState },
    UnexpectedRecordType(u8),
    NoRetryPending,
    RetryNotConfigured,
    InvalidRejectCode,
    VersionMismatch,
    CipherSuiteMismatch,
    UnofferedFeatures,
    ServerSignature,
    InvalidFinished,
    OutOfOrder,
    FrameTooLarge { size: usize, limit: usize },
    Record(RecordError),
    Handshake(HandshakeError),
    Params(ParamsError),
    Mux(MuxError),
    Secure(SecureError),
    Crypto(CryptoError),
    Auth(ServerAuthError),
    Encode(EncodeError),
    Frame(FrameError),
    RetryCookie(RetryCookieError),
    Shaping(ShapingError),
    Datagram(DatagramError),
}

impl From<DatagramError> for SessionError {
    fn from(error: DatagramError) -> Self {
        Self::Datagram(error)
    }
}

impl From<RecordError> for SessionError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<HandshakeError> for SessionError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

impl From<ParamsError> for SessionError {
    fn from(error: ParamsError) -> Self {
        Self::Params(error)
    }
}

impl From<MuxError> for SessionError {
    fn from(error: MuxError) -> Self {
        Self::Mux(error)
    }
}

impl From<SecureError> for SessionError {
    fn from(error: SecureError) -> Self {
        Self::Secure(error)
    }
}

impl From<CryptoError> for SessionError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<ServerAuthError> for SessionError {
    fn from(error: ServerAuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<EncodeError> for SessionError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

impl From<FrameError> for SessionError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl From<RetryCookieError> for SessionError {
    fn from(error: RetryCookieError) -> Self {
        Self::RetryCookie(error)
    }
}

impl From<ShapingError> for SessionError {
    fn from(error: ShapingError) -> Self {
        Self::Shaping(error)
    }
}
