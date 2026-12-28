use crate::record::RecordType;
use crate::varint::{self, DecodeError};

use super::{CarrierError, MAX_RECORD_HEADER_SIZE, RecordLimits};

#[derive(Debug, Clone)]
pub struct RecordReassembler {
    limits: RecordLimits,
    buffer: Vec<u8>,
    record_size: Option<usize>,
    failed: bool,
}

impl RecordReassembler {
    pub fn new(limits: RecordLimits) -> Self {
        Self {
            limits,
            buffer: Vec::with_capacity(MAX_RECORD_HEADER_SIZE),
            record_size: None,
            failed: false,
        }
    }

    pub const fn limits(&self) -> RecordLimits {
        self.limits
    }

    pub fn set_limits(&mut self, limits: RecordLimits) {
        self.limits = limits;
    }

    pub fn is_partial(&self) -> bool {
        !self.buffer.is_empty()
    }

    pub fn finish(&self) -> Result<(), CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        if self.is_partial() {
            return Err(CarrierError::TruncatedRecord);
        }
        Ok(())
    }

    pub fn next_record(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, CarrierError> {
        if self.failed {
            return Err(CarrierError::Failed);
        }
        let result = self.advance(input);
        if result.is_err() {
            self.failed = true;
            self.buffer = Vec::new();
        }
        result
    }

    fn advance(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, CarrierError> {
        while self.record_size.is_none() {
            let Some((&byte, rest)) = input.split_first() else {
                return Ok(None);
            };
            *input = rest;
            self.buffer.push(byte);
            self.parse_header()?;
        }
        let Some(record_size) = self.record_size else {
            return Ok(None);
        };
        let take = (record_size - self.buffer.len()).min(input.len());
        let (chunk, rest) = input.split_at(take);
        self.buffer.extend_from_slice(chunk);
        *input = rest;
        if self.buffer.len() < record_size {
            return Ok(None);
        }
        self.record_size = None;
        Ok(Some(std::mem::replace(
            &mut self.buffer,
            Vec::with_capacity(MAX_RECORD_HEADER_SIZE),
        )))
    }

    fn parse_header(&mut self) -> Result<(), CarrierError> {
        let Some((&ty, length)) = self.buffer.split_first() else {
            return Ok(());
        };
        let ty = RecordType::from_u8(ty);
        if ty == RecordType::DATAGRAM {
            return Err(CarrierError::UnexpectedDatagram);
        }
        let (declared, length_size) = match varint::decode(length) {
            Ok(decoded) => decoded,
            Err(DecodeError::Truncated) => return Ok(()),
            Err(DecodeError::NonCanonical | DecodeError::ExceedsLimit) => {
                return Err(CarrierError::NonCanonicalVarint);
            }
        };
        let body_length = self.limits.check_body_length(ty, declared)?;
        let record_size = 1 + length_size + body_length;
        self.buffer.reserve_exact(record_size - self.buffer.len());
        self.record_size = Some(record_size);
        Ok(())
    }
}
