use std::net::IpAddr;

use crate::codec::{ReadError, Reader};
use crate::error::ErrorCode;
use crate::service::ServiceError;
use crate::varint::{self, DecodeError, EncodeError, MAX_VARINT_SIZE};

use super::config::{put_tagged_address, read_tagged_address};
use super::{
    AddressError, ConfigError, IpConfigUpdate, IpDelivery, IpGroup, MAX_IP_CONFIG_SIZE, read_u16,
    valid_mtu,
};

pub const MAX_CONTROL_SIZE: usize = 1024;
pub const MAX_CONFIG_UPDATE_SIZE: usize =
    2 + varint::encoded_len(MAX_IP_CONFIG_SIZE as u64) + MAX_IP_CONFIG_SIZE;
const CONFIG_UPDATE_TYPE: u8 = 0x04;
const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV6_HEADER_SIZE: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStatus {
    Joined,
    Left,
    Denied,
    Error,
}

impl GroupStatus {
    fn parse(value: u8) -> Result<Self, ControlError> {
        match value {
            0 => Ok(Self::Joined),
            1 => Ok(Self::Left),
            2 => Ok(Self::Denied),
            3 => Ok(Self::Error),
            _ => Err(ControlError::InvalidStatus(value)),
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Joined => 0,
            Self::Left => 1,
            Self::Denied => 2,
            Self::Error => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control<'a> {
    JoinGroup(IpGroup<'a>),
    LeaveGroup(IpAddr),
    SetMtu(u16),
    ConfigUpdate(IpConfigUpdate<'a>),
    Diagnostic {
        code: u64,
        detail: &'a [u8],
    },
    GroupStatus {
        group: IpAddr,
        status: GroupStatus,
        code: u64,
    },
}

impl<'a> Control<'a> {
    fn parse(input: &'a [u8], delivery: IpDelivery) -> Result<Self, ControlError> {
        let mut reader = Reader::new(input);
        let control = match reader.read_u8()? {
            0x01 => {
                return Ok(Self::JoinGroup(
                    IpGroup::parse(reader.rest()).map_err(ControlError::Group)?,
                ));
            }
            0x02 => Self::LeaveGroup(read_group_address(&mut reader)?),
            0x03 => {
                let mtu = read_u16(&mut reader)?;
                if !valid_mtu(mtu) {
                    return Err(ControlError::InvalidMtu(mtu));
                }
                Self::SetMtu(mtu)
            }
            CONFIG_UPDATE_TYPE => {
                let config =
                    IpConfigUpdate::parse(reader.read_bytes()?).map_err(ControlError::Config)?;
                check_update_delivery(config, delivery)?;
                Self::ConfigUpdate(config)
            }
            0x05 => Self::Diagnostic {
                code: reader.read_varint()?,
                detail: reader.read_bytes()?,
            },
            0x06 => Self::GroupStatus {
                group: read_group_address(&mut reader)?,
                status: GroupStatus::parse(reader.read_u8()?)?,
                code: reader.read_varint()?,
            },
            ty => return Err(ControlError::UnknownType(ty)),
        };
        if !reader.is_empty() {
            return Err(ControlError::TrailingBytes);
        }
        Ok(control)
    }

    fn encode(&self, delivery: IpDelivery) -> Result<Vec<u8>, ControlError> {
        let mut out = vec![0];
        match self {
            Self::JoinGroup(group) => {
                if group.sources.len() > MAX_CONTROL_SIZE / group.family.address_len() {
                    return Err(ControlError::TooLarge);
                }
                out.push(0x01);
                group.encode(&mut out)?;
            }
            Self::LeaveGroup(group) => {
                out.push(0x02);
                put_group_address(&mut out, *group)?;
            }
            Self::SetMtu(mtu) => {
                if !valid_mtu(*mtu) {
                    return Err(ControlError::InvalidMtu(*mtu));
                }
                out.push(0x03);
                out.extend_from_slice(&mtu.to_be_bytes());
            }
            Self::ConfigUpdate(config) => {
                check_update_delivery(*config, delivery)?;
                out.push(CONFIG_UPDATE_TYPE);
                put_control_bytes(&mut out, config.as_bytes(), MAX_CONFIG_UPDATE_SIZE)?;
            }
            Self::Diagnostic { code, detail } => {
                out.push(0x05);
                varint::encode_into(*code, &mut out)?;
                put_control_bytes(&mut out, detail, MAX_CONTROL_SIZE)?;
            }
            Self::GroupStatus {
                group,
                status,
                code,
            } => {
                out.push(0x06);
                put_group_address(&mut out, *group)?;
                out.push(status.to_u8());
                varint::encode_into(*code, &mut out)?;
            }
        }
        if out.len() > control_size_limit(out[1]) {
            return Err(ControlError::TooLarge);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule<'a> {
    Packet(&'a [u8]),
    Control(Control<'a>),
}

impl<'a> Capsule<'a> {
    pub fn parse_payload(
        payload: &'a [u8],
        delivery: IpDelivery,
        mtu: u16,
    ) -> Result<Self, CapsuleError> {
        if !valid_mtu(mtu) {
            return Err(CapsuleError::InvalidMtu(mtu));
        }
        let Some((&first, body)) = payload.split_first() else {
            return Err(CapsuleError::MalformedPacket);
        };
        check_payload_start(first, payload.len() as u64, delivery, mtu)?;
        if first == 0 {
            let ty = *body
                .first()
                .ok_or(ReadError::Truncated)
                .map_err(ControlError::from)?;
            if payload.len() > control_size_limit(ty) {
                return Err(ControlError::TooLarge.into());
            }
            return Ok(Self::Control(Control::parse(body, delivery)?));
        }
        validate_packet_length(payload)?;
        Ok(Self::Packet(payload))
    }

    pub fn encode(
        &self,
        out: &mut Vec<u8>,
        delivery: IpDelivery,
        mtu: u16,
    ) -> Result<(), CapsuleError> {
        if !valid_mtu(mtu) {
            return Err(CapsuleError::InvalidMtu(mtu));
        }
        match self {
            Self::Packet(packet) => {
                let first = *packet.first().ok_or(CapsuleError::MalformedPacket)?;
                if first == 0 {
                    return Err(CapsuleError::MalformedPacket);
                }
                check_payload_start(first, packet.len() as u64, delivery, mtu)?;
                validate_packet_length(packet)?;
                put_capsule_payload(out, packet)
            }
            Self::Control(control) => put_capsule_payload(out, &control.encode(delivery)?),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CapsuleReader {
    delivery: IpDelivery,
    mtu: u16,
    header: [u8; MAX_VARINT_SIZE],
    header_len: usize,
    remaining: Option<u64>,
    payload: Vec<u8>,
    discarded: Option<CapsuleError>,
    failed: bool,
}

impl CapsuleReader {
    pub fn new(delivery: IpDelivery, mtu: u16) -> Result<Self, CapsuleError> {
        if !valid_mtu(mtu) {
            return Err(CapsuleError::InvalidMtu(mtu));
        }
        Ok(Self {
            delivery,
            mtu,
            header: [0; MAX_VARINT_SIZE],
            header_len: 0,
            remaining: None,
            payload: Vec::new(),
            discarded: None,
            failed: false,
        })
    }

    pub fn set_mtu(&mut self, mtu: u16) -> Result<(), CapsuleError> {
        if !valid_mtu(mtu) {
            return Err(CapsuleError::InvalidMtu(mtu));
        }
        self.mtu = mtu;
        Ok(())
    }

    pub fn finish(&self) -> Result<(), CapsuleError> {
        if self.failed {
            return Err(CapsuleError::Failed);
        }
        if self.header_len != 0 || self.remaining.is_some() {
            return Err(CapsuleError::TruncatedCapsule);
        }
        Ok(())
    }

    pub fn next_capsule(&mut self, input: &mut &[u8]) -> Result<Option<Capsule<'_>>, CapsuleError> {
        if self.failed {
            return Err(CapsuleError::Failed);
        }
        if self.remaining.is_none() {
            self.payload.clear();
            let Some(length) = self.read_length(input)? else {
                return Ok(None);
            };
            if length == 0 {
                return Err(CapsuleError::MalformedPacket);
            }
            self.remaining = Some(length);
        }
        let Some(mut remaining) = self.remaining else {
            return Ok(None);
        };
        if self.payload.is_empty() && self.discarded.is_none() {
            let Some(&first) = input.first() else {
                return Ok(None);
            };
            match check_payload_start(first, remaining, self.delivery, self.mtu) {
                Ok(()) => {}
                Err(error) if error.is_packet_error() => self.discarded = Some(error),
                Err(error) => {
                    self.failed = true;
                    return Err(error);
                }
            }
            if first == 0 && remaining > 1 {
                self.payload.push(first);
                *input = &input[1..];
                remaining -= 1;
                self.remaining = Some(remaining);
            }
        }
        if self.payload.as_slice() == [0] {
            let Some(&ty) = input.first() else {
                return Ok(None);
            };
            if remaining + 1 > control_size_limit(ty) as u64 {
                self.failed = true;
                return Err(ControlError::TooLarge.into());
            }
        }
        let take = remaining.min(input.len() as u64) as usize;
        let (chunk, rest) = input.split_at(take);
        *input = rest;
        if self.discarded.is_none() {
            self.payload.extend_from_slice(chunk);
        }
        if remaining > take as u64 {
            self.remaining = Some(remaining - take as u64);
            return Ok(None);
        }
        self.remaining = None;
        if let Some(error) = self.discarded.take() {
            return Err(error);
        }
        match Capsule::parse_payload(&self.payload, self.delivery, self.mtu) {
            Ok(capsule) => Ok(Some(capsule)),
            Err(error) => {
                self.failed = !error.is_packet_error();
                Err(error)
            }
        }
    }

    fn read_length(&mut self, input: &mut &[u8]) -> Result<Option<u64>, CapsuleError> {
        while let Some((&byte, rest)) = input.split_first() {
            self.header[self.header_len] = byte;
            self.header_len += 1;
            *input = rest;
            match varint::decode(&self.header[..self.header_len]) {
                Ok((length, _)) => {
                    self.header_len = 0;
                    return Ok(Some(length));
                }
                Err(DecodeError::Truncated) => {}
                Err(error) => {
                    self.failed = true;
                    return Err(CapsuleError::Length(error));
                }
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleError {
    Length(DecodeError),
    TruncatedCapsule,
    MalformedPacket,
    PacketTooLarge { size: u64, mtu: u16 },
    UnexpectedPacket,
    InvalidMtu(u16),
    Control(ControlError),
    Encode(EncodeError),
    Failed,
}

impl CapsuleError {
    pub const fn is_packet_error(self) -> bool {
        matches!(self, Self::MalformedPacket | Self::PacketTooLarge { .. })
    }

    pub const fn code(self) -> ErrorCode {
        match self {
            Self::MalformedPacket => ErrorCode::IP_MALFORMED_PACKET,
            Self::PacketTooLarge { .. } => ErrorCode::IP_MTU_EXCEEDED,
            _ => ErrorCode::INVALID_REQUEST,
        }
    }
}

impl From<ControlError> for CapsuleError {
    fn from(error: ControlError) -> Self {
        Self::Control(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    Read(ReadError),
    Encode(EncodeError),
    Group(ServiceError),
    Config(ConfigError),
    TooLarge,
    UnknownType(u8),
    InvalidMtu(u16),
    InvalidFamily(u8),
    InvalidGroupAddress,
    InvalidStatus(u8),
    TrailingBytes,
    DeliveryChanged,
}

impl From<ReadError> for ControlError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<EncodeError> for ControlError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

fn check_payload_start(
    first: u8,
    length: u64,
    delivery: IpDelivery,
    mtu: u16,
) -> Result<(), CapsuleError> {
    if first == 0 {
        if length > MAX_CONFIG_UPDATE_SIZE as u64 {
            return Err(ControlError::TooLarge.into());
        }
        return Ok(());
    }
    if !matches!(first >> 4, 4 | 6) {
        return Err(CapsuleError::MalformedPacket);
    }
    if delivery != IpDelivery::Reliable {
        return Err(CapsuleError::UnexpectedPacket);
    }
    if length > u64::from(mtu) {
        return Err(CapsuleError::PacketTooLarge { size: length, mtu });
    }
    Ok(())
}

fn check_update_delivery(
    config: IpConfigUpdate<'_>,
    delivery: IpDelivery,
) -> Result<(), ControlError> {
    if config.delivery().is_some_and(|updated| updated != delivery) {
        return Err(ControlError::DeliveryChanged);
    }
    Ok(())
}

fn validate_packet_length(packet: &[u8]) -> Result<(), CapsuleError> {
    let length = match packet {
        [first, _, high, low, ..] if first >> 4 == 4 => {
            let header_size = usize::from(first & 0x0f) * 4;
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            if header_size < IPV4_MIN_HEADER_SIZE || header_size > length {
                return Err(CapsuleError::MalformedPacket);
            }
            length
        }
        [first, _, _, _, high, low, ..] if first >> 4 == 6 => {
            IPV6_HEADER_SIZE + usize::from(u16::from_be_bytes([*high, *low]))
        }
        _ => return Err(CapsuleError::MalformedPacket),
    };
    if length != packet.len() {
        return Err(CapsuleError::MalformedPacket);
    }
    Ok(())
}

fn read_group_address(reader: &mut Reader<'_>) -> Result<IpAddr, ControlError> {
    let group = read_tagged_address(reader).map_err(|error| match error {
        AddressError::Read(error) => ControlError::Read(error),
        AddressError::InvalidFamily(value) => ControlError::InvalidFamily(value),
    })?;
    if !group.is_multicast() {
        return Err(ControlError::InvalidGroupAddress);
    }
    Ok(group)
}

fn put_group_address(out: &mut Vec<u8>, group: IpAddr) -> Result<(), ControlError> {
    if !group.is_multicast() {
        return Err(ControlError::InvalidGroupAddress);
    }
    put_tagged_address(out, group);
    Ok(())
}

const fn control_size_limit(ty: u8) -> usize {
    if ty == CONFIG_UPDATE_TYPE {
        MAX_CONFIG_UPDATE_SIZE
    } else {
        MAX_CONTROL_SIZE
    }
}

fn put_control_bytes(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), ControlError> {
    let length = bytes.len() as u64;
    if length > limit as u64 || out.len() + varint::encoded_len(length) + bytes.len() > limit {
        return Err(ControlError::TooLarge);
    }
    varint::encode_into(length, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_capsule_payload(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), CapsuleError> {
    varint::encode_into(payload.len() as u64, out).map_err(CapsuleError::Encode)?;
    out.extend_from_slice(payload);
    Ok(())
}
