pub const MAX: u64 = (1 << 62) - 1;
pub(crate) const MAX_VARINT_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    NonCanonical,
    ExceedsLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    ValueTooLarge,
    BufferTooShort,
}

pub const fn encoded_len(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16_384 {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

pub fn decode(input: &[u8]) -> Result<(u64, usize), DecodeError> {
    let Some(&first) = input.first() else {
        return Err(DecodeError::Truncated);
    };
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Err(DecodeError::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &input[1..len] {
        value = (value << 8) | u64::from(byte);
    }
    if encoded_len(value) != len {
        return Err(DecodeError::NonCanonical);
    }
    Ok((value, len))
}

pub fn decode_limited(input: &[u8], limit: u64) -> Result<(u64, usize), DecodeError> {
    let (value, len) = decode(input)?;
    if value > limit {
        return Err(DecodeError::ExceedsLimit);
    }
    Ok((value, len))
}

pub fn encode(value: u64, out: &mut [u8]) -> Result<usize, EncodeError> {
    if value > MAX {
        return Err(EncodeError::ValueTooLarge);
    }
    let len = encoded_len(value);
    if out.len() < len {
        return Err(EncodeError::BufferTooShort);
    }
    let bytes = value.to_be_bytes();
    match len {
        1 => out[0] = bytes[7],
        2 => {
            out[0] = 0x40 | bytes[6];
            out[1] = bytes[7];
        }
        4 => {
            out[0] = 0x80 | bytes[4];
            out[1] = bytes[5];
            out[2] = bytes[6];
            out[3] = bytes[7];
        }
        _ => {
            out[0] = 0xc0 | bytes[0];
            out[1] = bytes[1];
            out[2] = bytes[2];
            out[3] = bytes[3];
            out[4] = bytes[4];
            out[5] = bytes[5];
            out[6] = bytes[6];
            out[7] = bytes[7];
        }
    }
    Ok(len)
}

pub fn encode_into(value: u64, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    let mut buf = [0u8; 8];
    let len = encode(value, &mut buf)?;
    out.extend_from_slice(&buf[..len]);
    Ok(())
}
