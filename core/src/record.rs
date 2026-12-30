use crate::codec::{ReadError, Reader};
use crate::varint::{self, EncodeError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordType(u8);

impl RecordType {
    pub const CLIENT_HELLO: Self = Self(0x01);
    pub const SERVER_HELLO: Self = Self(0x02);
    pub const FINISHED: Self = Self(0x03);
    pub const APPLICATION: Self = Self(0x04);
    pub const KEY_UPDATE: Self = Self(0x05);
    pub const RETRY: Self = Self(0x06);
    pub const HANDSHAKE_CLOSE: Self = Self(0x07);
    pub const DATAGRAM: Self = Self(0x81);

    pub const fn from_u8(value: u8) -> Self {
        Self(value)
    }

    pub const fn to_u8(self) -> u8 {
        self.0
    }

    pub const fn is_plaintext(self) -> bool {
        matches!(self.0, 0x01..=0x02 | 0x06..=0x07)
    }

    pub const fn is_protected(self) -> bool {
        matches!(self.0, 0x03..=0x05)
    }

    pub const fn is_application(self) -> bool {
        self.0 == 0x04
    }

    pub const fn is_within_range(self) -> bool {
        self.0 >= 0x08 && self.0 <= 0x7f
    }

    pub const fn is_extension_defined(self) -> bool {
        self.0 >= 0x80 && self.0 != Self::DATAGRAM.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    ty: RecordType,
    body: &'a [u8],
}

impl<'a> Record<'a> {
    pub fn ty(&self) -> RecordType {
        self.ty
    }

    pub fn body(&self) -> &'a [u8] {
        self.body
    }

    pub fn into_parts(self) -> (RecordType, &'a [u8]) {
        (self.ty, self.body)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.push(self.ty.to_u8());
        varint::encode_into(self.body.len() as u64, out)?;
        out.extend_from_slice(self.body);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    TruncatedHeader,
    NonCanonicalVarint,
    BodyPastEnd { declared: u64, available: usize },
}

pub fn records(input: &[u8]) -> RecordIter<'_> {
    RecordIter {
        reader: Reader::new(input),
        failed: false,
    }
}

#[derive(Debug, Clone)]
pub struct RecordIter<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> RecordIter<'a> {
    fn parse_next(&mut self) -> Result<Record<'a>, RecordError> {
        let ty = self
            .reader
            .read_u8()
            .map_err(|_| RecordError::TruncatedHeader)?;
        let declared = self.reader.read_varint().map_err(|error| match error {
            ReadError::Truncated => RecordError::TruncatedHeader,
            ReadError::NonCanonicalVarint => RecordError::NonCanonicalVarint,
            ReadError::ExceedsLimit => RecordError::TruncatedHeader,
        })?;
        let available = self.reader.remaining();
        let length = usize::try_from(declared).map_err(|_| RecordError::BodyPastEnd {
            declared,
            available,
        })?;
        if length > available {
            return Err(RecordError::BodyPastEnd {
                declared,
                available,
            });
        }
        let body = self
            .reader
            .read_exact(length)
            .map_err(|_| RecordError::BodyPastEnd {
                declared,
                available,
            })?;
        Ok(Record {
            ty: RecordType::from_u8(ty),
            body,
        })
    }
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Result<Record<'a>, RecordError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let record = self.parse_next();
        if record.is_err() {
            self.failed = true;
        }
        Some(record)
    }
}
