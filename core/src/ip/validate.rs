use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::ErrorCode;

const IPV4_HEADER_SIZE: usize = 20;
const IPV6_HEADER_SIZE: usize = 40;
const MAX_EXTENSION_HEADERS: usize = 8;
const MAX_EXTENSION_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacket<'a> {
    bytes: &'a [u8],
    source: IpAddr,
    destination: IpAddr,
}

impl<'a> IpPacket<'a> {
    pub fn parse(bytes: &'a [u8], check_ipv4_checksum: bool) -> Result<Self, IpPacketError> {
        let (source, destination) = match bytes.first().map(|byte| byte >> 4) {
            Some(4) => ipv4(bytes, check_ipv4_checksum)?,
            Some(6) => ipv6(bytes)?,
            _ => return Err(IpPacketError::Version),
        };
        Ok(Self {
            bytes,
            source,
            destination,
        })
    }

    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    pub const fn source(self) -> IpAddr {
        self.source
    }

    pub const fn destination(self) -> IpAddr {
        self.destination
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPacketError {
    Version,
    Length,
    Checksum,
    Options,
    SourceRouting,
    ExtensionChain,
    HomeAddress,
    Jumbogram,
    MappedAddress,
}

impl IpPacketError {
    pub const fn code(self) -> ErrorCode {
        ErrorCode::IP_MALFORMED_PACKET
    }
}

fn ipv4(bytes: &[u8], check_checksum: bool) -> Result<(IpAddr, IpAddr), IpPacketError> {
    let fixed = bytes
        .first_chunk::<IPV4_HEADER_SIZE>()
        .ok_or(IpPacketError::Length)?;
    let header_len = usize::from(fixed[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
    if header_len < IPV4_HEADER_SIZE || header_len > total_len || total_len != bytes.len() {
        return Err(IpPacketError::Length);
    }
    let header = &bytes[..header_len];
    if check_checksum {
        let mut sum = 0u32;
        for [high, low] in header.as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([*high, *low]));
        }
        while sum > u32::from(u16::MAX) {
            sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
        }
        if sum != u32::from(u16::MAX) {
            return Err(IpPacketError::Checksum);
        }
    }
    ipv4_options(&header[IPV4_HEADER_SIZE..])?;
    let source = Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]);
    let destination = Ipv4Addr::new(fixed[16], fixed[17], fixed[18], fixed[19]);
    Ok((source.into(), destination.into()))
}

fn ipv4_options(mut options: &[u8]) -> Result<(), IpPacketError> {
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 if rest.iter().all(|&byte| byte == 0) => return Ok(()),
            0 => return Err(IpPacketError::Options),
            1 => options = rest,
            131 | 137 => return Err(IpPacketError::SourceRouting),
            _ => {
                let len = usize::from(*rest.first().ok_or(IpPacketError::Options)?);
                if len < 2 || len > options.len() {
                    return Err(IpPacketError::Options);
                }
                options = &options[len..];
            }
        }
    }
    Ok(())
}

fn ipv6(bytes: &[u8]) -> Result<(IpAddr, IpAddr), IpPacketError> {
    let fixed = bytes
        .first_chunk::<IPV6_HEADER_SIZE>()
        .ok_or(IpPacketError::Length)?;
    let payload = &bytes[IPV6_HEADER_SIZE..];
    let payload_len = usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
    if payload_len == 0 && !payload.is_empty() {
        return Err(IpPacketError::Jumbogram);
    }
    if payload_len != payload.len() {
        return Err(IpPacketError::Length);
    }
    let source = fixed[8..24]
        .first_chunk::<16>()
        .ok_or(IpPacketError::Length)?;
    let destination = fixed[24..]
        .first_chunk::<16>()
        .ok_or(IpPacketError::Length)?;
    let source = Ipv6Addr::from(*source);
    let destination = Ipv6Addr::from(*destination);
    if source.to_ipv4_mapped().is_some() || destination.to_ipv4_mapped().is_some() {
        return Err(IpPacketError::MappedAddress);
    }
    ipv6_extensions(fixed[6], payload)?;
    Ok((source.into(), destination.into()))
}

fn ipv6_extensions(mut next: u8, mut payload: &[u8]) -> Result<(), IpPacketError> {
    let mut count = 0;
    let mut total_len = 0;
    let mut fragmented = false;
    while matches!(next, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
        let &[following, length, ..] = payload else {
            return Err(IpPacketError::ExtensionChain);
        };
        let len = match next {
            44 => 8,
            51 => (usize::from(length) + 2) * 4,
            _ => (usize::from(length) + 1) * 8,
        };
        count += 1;
        total_len += len;
        if count > MAX_EXTENSION_HEADERS || total_len > MAX_EXTENSION_BYTES {
            return Err(IpPacketError::ExtensionChain);
        }
        let (header, rest) = payload
            .split_at_checked(len)
            .ok_or(IpPacketError::ExtensionChain)?;
        match next {
            0 if count != 1 => return Err(IpPacketError::ExtensionChain),
            0 | 60 => ipv6_options(&header[2..])?,
            43 if header[3] != 0 => return Err(IpPacketError::SourceRouting),
            44 if fragmented => return Err(IpPacketError::ExtensionChain),
            44 => {
                fragmented = true;
                let fragment = u16::from_be_bytes([header[2], header[3]]);
                if fragment & 0xfff8 != 0 {
                    return Ok(());
                }
            }
            51 if len < 12 || len % 8 != 0 => return Err(IpPacketError::ExtensionChain),
            _ => {}
        }
        next = following;
        payload = rest;
    }
    Ok(())
}

fn ipv6_options(mut options: &[u8]) -> Result<(), IpPacketError> {
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 => options = rest,
            0xc9 => return Err(IpPacketError::HomeAddress),
            0xc2 => return Err(IpPacketError::Jumbogram),
            _ => {
                let (&len, data) = rest.split_first().ok_or(IpPacketError::Options)?;
                options = data.get(usize::from(len)..).ok_or(IpPacketError::Options)?;
            }
        }
    }
    Ok(())
}
