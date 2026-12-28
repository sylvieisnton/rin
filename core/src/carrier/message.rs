use crate::codec::{ReadError, Reader};
use crate::record::{Record, RecordType, records};

use super::{CarrierError, RecordLimits};

pub fn validate_message(message: &[u8], limits: RecordLimits) -> Result<Record<'_>, CarrierError> {
    limits.check_message_size(message.len())?;
    let mut reader = Reader::new(message);
    let ty = RecordType::from_u8(
        reader
            .read_u8()
            .map_err(|_| CarrierError::TruncatedHeader)?,
    );
    if ty == RecordType::DATAGRAM {
        return Err(CarrierError::UnexpectedDatagram);
    }
    let declared = reader.read_varint().map_err(|error| match error {
        ReadError::NonCanonicalVarint => CarrierError::NonCanonicalVarint,
        ReadError::Truncated | ReadError::ExceedsLimit => CarrierError::TruncatedHeader,
    })?;
    let declared = limits.check_body_length(ty, declared)?;
    let actual = reader.remaining();
    if declared != actual {
        return Err(CarrierError::LengthMismatch { declared, actual });
    }
    match records(message).next() {
        Some(Ok(record)) => Ok(record),
        _ => Err(CarrierError::TruncatedRecord),
    }
}

pub fn validate_datagram(message: &[u8], max_datagram_size: u32) -> Result<(), CarrierError> {
    let limit = usize::try_from(max_datagram_size).unwrap_or(usize::MAX);
    if message.len() > limit {
        return Err(CarrierError::MessageTooLarge {
            size: message.len(),
            limit,
        });
    }
    let Some(&ty) = message.first() else {
        return Err(CarrierError::TruncatedHeader);
    };
    if ty != RecordType::DATAGRAM.to_u8() {
        return Err(CarrierError::NotDatagram { ty });
    }
    Ok(())
}
