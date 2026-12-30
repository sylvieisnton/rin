use crate::codec::{ReadError, Reader};
use crate::error::ErrorCode;
use crate::varint::{self, EncodeError};

pub const FLAG_FINISHED: u8 = 0x01;
pub const FLAG_ACKNOWLEDGED: u8 = 0x02;
pub const FLAG_OPTIONAL: u8 = 0x80;
pub const MAX_REASON: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Bidirectional,
    Unidirectional,
}

impl Direction {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Bidirectional),
            1 => Some(Self::Unidirectional),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Bidirectional => 0,
            Self::Unidirectional => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCutoffs {
    pub bidirectional: u64,
    pub unidirectional: u64,
}

impl StreamCutoffs {
    const MAX_COUNT: u64 = (varint::MAX >> 2) + 1;

    pub const fn accepts(self, direction: Direction, index: u64) -> bool {
        index
            < match direction {
                Direction::Bidirectional => self.bidirectional,
                Direction::Unidirectional => self.unidirectional,
            }
    }

    pub(crate) const fn is_valid(self) -> bool {
        self.bidirectional <= Self::MAX_COUNT && self.unidirectional <= Self::MAX_COUNT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Urgency(u8);

impl Urgency {
    pub const U0: Self = Self(0);
    pub const U1: Self = Self(1);
    pub const U2: Self = Self(2);
    pub const U3: Self = Self(3);
    pub const U4: Self = Self(4);
    pub const U5: Self = Self(5);
    pub const U6: Self = Self(6);
    pub const U7: Self = Self(7);

    pub const fn new(value: u8) -> Option<Self> {
        if value <= 7 { Some(Self(value)) } else { None }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    Padding {
        len: usize,
    },
    Ping {
        nonce: u64,
        ack: bool,
    },
    GoAway {
        cutoffs: StreamCutoffs,
        code: ErrorCode,
        reason: &'a [u8],
    },
    ConnectionClose {
        code: ErrorCode,
        reason: &'a [u8],
    },
    MaxData {
        increment: u64,
    },
    MaxStreams {
        direction: Direction,
        increment: u64,
    },
    Data {
        stream_id: u64,
        fin: bool,
        payload: &'a [u8],
    },
    ResetStream {
        stream_id: u64,
        code: ErrorCode,
        final_size: u64,
    },
    StopSending {
        stream_id: u64,
        code: ErrorCode,
    },
    MaxStreamData {
        stream_id: u64,
        increment: u64,
    },
    StreamPriority {
        stream_id: u64,
        urgency: Urgency,
        incremental: bool,
    },
    StreamDataBlocked {
        stream_id: u64,
        limit: u64,
    },
    DataBlocked {
        limit: u64,
    },
    Unknown {
        ty: u64,
        flags: u8,
        stream_id: u64,
        body: &'a [u8],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TruncatedHeader,
    NonCanonicalVarint,
    BodyPastEnd { declared: u64, available: usize },
    UnknownCritical { ty: u64 },
    InvalidBody { ty: u64 },
}

impl FrameError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::TruncatedHeader | Self::NonCanonicalVarint | Self::InvalidBody { .. } => {
                ErrorCode::ENCODING
            }
            Self::BodyPastEnd { .. } => ErrorCode::SIZE,
            Self::UnknownCritical { .. } => ErrorCode::PROTOCOL,
        }
    }
}

pub fn frames(record: &[u8]) -> FrameIter<'_> {
    FrameIter {
        reader: Reader::new(record),
        failed: false,
    }
}

#[derive(Debug, Clone)]
pub struct FrameIter<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> FrameIter<'a> {
    fn parse_next(&mut self) -> Result<Frame<'a>, FrameError> {
        let ty = self.reader.read_varint().map_err(header_error)?;
        let flags = self
            .reader
            .read_u8()
            .map_err(|_| FrameError::TruncatedHeader)?;
        let stream_id = self.reader.read_varint().map_err(header_error)?;
        let declared = self.reader.read_varint().map_err(header_error)?;
        let available = self.reader.remaining();
        let length = usize::try_from(declared).map_err(|_| FrameError::BodyPastEnd {
            declared,
            available,
        })?;
        if length > available {
            return Err(FrameError::BodyPastEnd {
                declared,
                available,
            });
        }
        let body = self
            .reader
            .read_exact(length)
            .map_err(|_| FrameError::BodyPastEnd {
                declared,
                available,
            })?;
        Frame::parse(ty, flags, stream_id, body)
    }
}

impl<'a> Iterator for FrameIter<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let frame = self.parse_next();
        if frame.is_err() {
            self.failed = true;
        }
        Some(frame)
    }
}

impl<'a> Frame<'a> {
    fn parse(ty: u64, flags: u8, stream_id: u64, body: &'a [u8]) -> Result<Self, FrameError> {
        match ty {
            0x00 => {
                if body.iter().any(|&byte| byte != 0) {
                    return Err(FrameError::InvalidBody { ty });
                }
                Ok(Self::Padding { len: body.len() })
            }
            0x01 => {
                let mut reader = Reader::new(body);
                let nonce = reader
                    .read_u64()
                    .map_err(|_| FrameError::InvalidBody { ty })?;
                expect_end(&reader, ty)?;
                Ok(Self::Ping {
                    nonce,
                    ack: flags & FLAG_ACKNOWLEDGED != 0,
                })
            }
            0x02 => {
                let mut reader = Reader::new(body);
                let cutoffs = StreamCutoffs {
                    bidirectional: body_varint(&mut reader, ty)?,
                    unidirectional: body_varint(&mut reader, ty)?,
                };
                if !cutoffs.is_valid() {
                    return Err(FrameError::InvalidBody { ty });
                }
                let code = ErrorCode::from_wire(body_varint(&mut reader, ty)?);
                let reason = read_reason(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::GoAway {
                    cutoffs,
                    code,
                    reason,
                })
            }
            0x03 => {
                let mut reader = Reader::new(body);
                let code = ErrorCode::from_wire(body_varint(&mut reader, ty)?);
                let reason = read_reason(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::ConnectionClose { code, reason })
            }
            0x04 => {
                let mut reader = Reader::new(body);
                let increment = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::MaxData { increment })
            }
            0x05 => {
                let mut reader = Reader::new(body);
                let direction = Direction::from_u8(body_u8(&mut reader, ty)?)
                    .ok_or(FrameError::InvalidBody { ty })?;
                let increment = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::MaxStreams {
                    direction,
                    increment,
                })
            }
            0x06 => Ok(Self::Data {
                stream_id,
                fin: flags & FLAG_FINISHED != 0,
                payload: body,
            }),
            0x07 => {
                let mut reader = Reader::new(body);
                let code = ErrorCode::from_wire(body_varint(&mut reader, ty)?);
                let final_size = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::ResetStream {
                    stream_id,
                    code,
                    final_size,
                })
            }
            0x08 => {
                let mut reader = Reader::new(body);
                let code = ErrorCode::from_wire(body_varint(&mut reader, ty)?);
                expect_end(&reader, ty)?;
                Ok(Self::StopSending { stream_id, code })
            }
            0x09 => {
                let mut reader = Reader::new(body);
                let increment = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::MaxStreamData {
                    stream_id,
                    increment,
                })
            }
            0x0a => {
                let mut reader = Reader::new(body);
                let urgency = Urgency::new(body_u8(&mut reader, ty)?)
                    .ok_or(FrameError::InvalidBody { ty })?;
                let incremental = match body_u8(&mut reader, ty)? {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError::InvalidBody { ty }),
                };
                expect_end(&reader, ty)?;
                Ok(Self::StreamPriority {
                    stream_id,
                    urgency,
                    incremental,
                })
            }
            0x0b => {
                let mut reader = Reader::new(body);
                let limit = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::StreamDataBlocked { stream_id, limit })
            }
            0x0c => {
                let mut reader = Reader::new(body);
                let limit = body_varint(&mut reader, ty)?;
                expect_end(&reader, ty)?;
                Ok(Self::DataBlocked { limit })
            }
            _ => {
                if flags & FLAG_OPTIONAL != 0 {
                    Ok(Self::Unknown {
                        ty,
                        flags,
                        stream_id,
                        body,
                    })
                } else {
                    Err(FrameError::UnknownCritical { ty })
                }
            }
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match *self {
            Self::Padding { len } => {
                let wire_len = u64::try_from(len).map_err(|_| EncodeError::ValueTooLarge)?;
                put_header(out, 0x00, 0, 0, wire_len)?;
                let end = out
                    .len()
                    .checked_add(len)
                    .ok_or(EncodeError::ValueTooLarge)?;
                out.resize(end, 0);
                Ok(())
            }
            Self::Ping { nonce, ack } => {
                put_header(out, 0x01, if ack { FLAG_ACKNOWLEDGED } else { 0 }, 0, 8)?;
                out.extend_from_slice(&nonce.to_be_bytes());
                Ok(())
            }
            Self::GoAway {
                cutoffs,
                code,
                reason,
            } => {
                if !cutoffs.is_valid() {
                    return Err(EncodeError::ValueTooLarge);
                }
                let mut body = Vec::new();
                put_varint(&mut body, cutoffs.bidirectional)?;
                put_varint(&mut body, cutoffs.unidirectional)?;
                put_varint(&mut body, code.to_wire())?;
                put_reason(&mut body, reason)?;
                put_frame(out, 0x02, 0, 0, &body)
            }
            Self::ConnectionClose { code, reason } => {
                let mut body = Vec::new();
                put_varint(&mut body, code.to_wire())?;
                put_reason(&mut body, reason)?;
                put_frame(out, 0x03, 0, 0, &body)
            }
            Self::MaxData { increment } => {
                let mut body = Vec::new();
                put_varint(&mut body, increment)?;
                put_frame(out, 0x04, 0, 0, &body)
            }
            Self::MaxStreams {
                direction,
                increment,
            } => {
                let mut body = vec![direction.to_u8()];
                put_varint(&mut body, increment)?;
                put_frame(out, 0x05, 0, 0, &body)
            }
            Self::Data {
                stream_id,
                fin,
                payload,
            } => {
                put_header(
                    out,
                    0x06,
                    if fin { FLAG_FINISHED } else { 0 },
                    stream_id,
                    payload.len() as u64,
                )?;
                out.extend_from_slice(payload);
                Ok(())
            }
            Self::ResetStream {
                stream_id,
                code,
                final_size,
            } => {
                let mut body = Vec::new();
                put_varint(&mut body, code.to_wire())?;
                put_varint(&mut body, final_size)?;
                put_frame(out, 0x07, 0, stream_id, &body)
            }
            Self::StopSending { stream_id, code } => {
                let mut body = Vec::new();
                put_varint(&mut body, code.to_wire())?;
                put_frame(out, 0x08, 0, stream_id, &body)
            }
            Self::MaxStreamData {
                stream_id,
                increment,
            } => {
                let mut body = Vec::new();
                put_varint(&mut body, increment)?;
                put_frame(out, 0x09, 0, stream_id, &body)
            }
            Self::StreamPriority {
                stream_id,
                urgency,
                incremental,
            } => {
                let body = [urgency.get(), u8::from(incremental)];
                put_frame(out, 0x0a, 0, stream_id, &body)
            }
            Self::StreamDataBlocked { stream_id, limit } => {
                let mut body = Vec::new();
                put_varint(&mut body, limit)?;
                put_frame(out, 0x0b, 0, stream_id, &body)
            }
            Self::DataBlocked { limit } => {
                let mut body = Vec::new();
                put_varint(&mut body, limit)?;
                put_frame(out, 0x0c, 0, 0, &body)
            }
            Self::Unknown {
                ty,
                flags,
                stream_id,
                body,
            } => put_frame(out, ty, flags, stream_id, body),
        }
    }
}

fn header_error(error: ReadError) -> FrameError {
    match error {
        ReadError::Truncated => FrameError::TruncatedHeader,
        ReadError::NonCanonicalVarint => FrameError::NonCanonicalVarint,
        ReadError::ExceedsLimit => FrameError::TruncatedHeader,
    }
}

fn expect_end(reader: &Reader<'_>, ty: u64) -> Result<(), FrameError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(FrameError::InvalidBody { ty })
    }
}

fn body_varint(reader: &mut Reader<'_>, ty: u64) -> Result<u64, FrameError> {
    reader
        .read_varint()
        .map_err(|_| FrameError::InvalidBody { ty })
}

fn body_u8(reader: &mut Reader<'_>, ty: u64) -> Result<u8, FrameError> {
    reader.read_u8().map_err(|_| FrameError::InvalidBody { ty })
}

fn read_reason<'a>(reader: &mut Reader<'a>, ty: u64) -> Result<&'a [u8], FrameError> {
    let reason = reader
        .read_bytes()
        .map_err(|_| FrameError::InvalidBody { ty })?;
    if reason.len() > MAX_REASON || core::str::from_utf8(reason).is_err() {
        return Err(FrameError::InvalidBody { ty });
    }
    Ok(reason)
}

fn put_reason(out: &mut Vec<u8>, reason: &[u8]) -> Result<(), EncodeError> {
    if reason.len() > MAX_REASON || core::str::from_utf8(reason).is_err() {
        return Err(EncodeError::ValueTooLarge);
    }
    put_bytes(out, reason)
}

fn put_varint(out: &mut Vec<u8>, value: u64) -> Result<(), EncodeError> {
    varint::encode_into(value, out)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EncodeError> {
    put_varint(out, bytes.len() as u64)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_header(
    out: &mut Vec<u8>,
    ty: u64,
    flags: u8,
    stream_id: u64,
    length: u64,
) -> Result<(), EncodeError> {
    put_varint(out, ty)?;
    out.push(flags);
    put_varint(out, stream_id)?;
    put_varint(out, length)?;
    Ok(())
}

fn put_frame(
    out: &mut Vec<u8>,
    ty: u64,
    flags: u8,
    stream_id: u64,
    body: &[u8],
) -> Result<(), EncodeError> {
    put_header(out, ty, flags, stream_id, body.len() as u64)?;
    out.extend_from_slice(body);
    Ok(())
}
