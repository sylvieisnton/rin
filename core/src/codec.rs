use crate::varint::{self, DecodeError as VarIntDecodeError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Truncated,
    NonCanonicalVarint,
    ExceedsLimit,
}

impl From<VarIntDecodeError> for ReadError {
    fn from(error: VarIntDecodeError) -> Self {
        match error {
            VarIntDecodeError::Truncated => Self::Truncated,
            VarIntDecodeError::NonCanonical => Self::NonCanonicalVarint,
            VarIntDecodeError::ExceedsLimit => Self::ExceedsLimit,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    pub fn read_u8(&mut self) -> Result<u8, ReadError> {
        let byte = *self.buf.get(self.pos).ok_or(ReadError::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    pub fn read_u64(&mut self) -> Result<u64, ReadError> {
        let bytes = self.read_exact(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(value))
    }

    pub fn read_varint(&mut self) -> Result<u64, ReadError> {
        let (value, len) = varint::decode(self.rest())?;
        self.pos += len;
        Ok(value)
    }

    pub fn read_varint_limited(&mut self, limit: u64) -> Result<u64, ReadError> {
        let (value, len) = varint::decode_limited(self.rest(), limit)?;
        self.pos += len;
        Ok(value)
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ReadError> {
        let end = self.pos.checked_add(len).ok_or(ReadError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(ReadError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], ReadError> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_| ReadError::Truncated)?;
        self.read_exact(len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair<'a> {
    ty: u64,
    value: &'a [u8],
}

impl<'a> Pair<'a> {
    pub fn ty(&self) -> u64 {
        self.ty
    }

    pub fn value(&self) -> &'a [u8] {
        self.value
    }

    pub fn into_parts(self) -> (u64, &'a [u8]) {
        (self.ty, self.value)
    }
}

#[derive(Debug, Clone)]
pub struct IterPair<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> IterPair<'a> {
    fn read_entry(&mut self) -> Result<Pair<'a>, ReadError> {
        let ty = self.reader.read_varint()?;
        let value = self.reader.read_bytes()?;
        Ok(Pair { ty, value })
    }
}

impl<'a> Iterator for IterPair<'a> {
    type Item = Result<Pair<'a>, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let entry = self.read_entry();
        if entry.is_err() {
            self.failed = true;
        }
        Some(entry)
    }
}

pub fn pairs(input: &[u8]) -> IterPair<'_> {
    IterPair {
        reader: Reader::new(input),
        failed: false,
    }
}
