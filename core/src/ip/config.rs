use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::codec::{ReadError, Reader, pairs};
use crate::error::ErrorCode;
use crate::service::{IpFamily, ServiceError};
use crate::varint::{self, EncodeError};

use super::{
    AddressError, IpDelivery, IpGroup, MAX_GROUPS, address_family, put_address, read_address,
    read_array, read_family, read_u16, valid_mtu,
};

const REQUIRE: u64 = 0x00;
const MTU: u64 = 0x02;
const DELIVERY: u64 = 0x03;
const GROUP: u64 = 0x04;
const ADDRESS: u64 = 0x05;
const ROUTE: u64 = 0x06;
const GATEWAY: u64 = 0x07;
const MAX_DATAGRAM_SIZE: u64 = 0x08;
const LEASE_EXPIRY: u64 = 0x09;
const SERVER_NAME: u64 = 0x0a;
const DNS_SERVER: u64 = 0x0b;
const BROADCAST: u64 = 0x0c;
const LINK_LOCAL: u64 = 0x0d;
const PREFIX: u64 = 0x0e;
const CLEAR: u64 = 0x0f;

pub const MAX_IP_CONFIG_SIZE: usize = 65_536;
const MAX_ADDRESSES_PER_FAMILY: usize = 8;
const MAX_ROUTES: usize = 256;
const ROUTE_GATEWAY_PRESENT: u8 = 0x01;
const KNOWN_FLAGS: u8 = 0x07;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    pub address: IpAddr,
    pub prefix_len: u8,
    pub flags: u8,
}

impl IpPrefix {
    pub fn contains(self, address: IpAddr) -> bool {
        if self.prefix_len == 0 {
            return address.is_ipv4() == self.address.is_ipv4();
        }
        match (self.address, address) {
            (IpAddr::V4(base), IpAddr::V4(address)) if self.prefix_len <= 32 => {
                let shift = 32 - self.prefix_len;
                u32::from(base) >> shift == u32::from(address) >> shift
            }
            (IpAddr::V6(base), IpAddr::V6(address)) if self.prefix_len <= 128 => {
                let shift = 128 - self.prefix_len;
                u128::from(base) >> shift == u128::from(address) >> shift
            }
            _ => false,
        }
    }

    fn parse(reader: &mut Reader<'_>) -> Result<Self, ConfigError> {
        let family = read_family(reader)?;
        let prefix_len = reader.read_u8()?;
        if usize::from(prefix_len) > family.address_len() * 8 {
            return Err(ConfigError::InvalidPrefixLength { family, prefix_len });
        }
        let flags = reader.read_u8()? & KNOWN_FLAGS;
        let address = read_address(reader, family)?;
        Ok(Self {
            address,
            prefix_len,
            flags,
        })
    }

    fn encode_header(self, out: &mut Vec<u8>, flags: u8) -> Result<(), ConfigError> {
        let family = address_family(self.address);
        if usize::from(self.prefix_len) > family.address_len() * 8 {
            return Err(ConfigError::InvalidPrefixLength {
                family,
                prefix_len: self.prefix_len,
            });
        }
        out.extend_from_slice(&[family.to_u8(), self.prefix_len, flags]);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpConfigEntry<'a> {
    Require(&'a [u8]),
    Mtu(u16),
    Delivery(IpDelivery),
    Group(IpGroup<'a>),
    Address(IpPrefix),
    Route {
        destination: IpPrefix,
        metric: u16,
        gateway: Option<IpAddr>,
    },
    Gateway(IpAddr),
    MaxDatagramSize(u32),
    LeaseExpiry(u64),
    ServerName(&'a str),
    DnsServer {
        address: IpAddr,
        port: u16,
    },
    Broadcast(IpAddr),
    LinkLocal(IpAddr),
    Prefix(IpPrefix),
}

impl<'a> IpConfigEntry<'a> {
    fn parse(ty: u64, value: &'a [u8]) -> Result<Option<Self>, ConfigError> {
        let mut reader = Reader::new(value);
        let entry = match ty {
            REQUIRE => return Ok(Some(Self::Require(value))),
            MTU => Self::Mtu(read_mtu(&mut reader)?),
            DELIVERY => {
                let value = reader.read_u8()?;
                Self::Delivery(
                    IpDelivery::from_u8(value).ok_or(ConfigError::InvalidDelivery(value))?,
                )
            }
            GROUP => {
                return Ok(Some(Self::Group(
                    IpGroup::parse(value).map_err(ConfigError::Group)?,
                )));
            }
            ADDRESS => Self::Address(IpPrefix::parse(&mut reader)?),
            ROUTE => {
                let family = read_family(&mut reader)?;
                let prefix_len = reader.read_u8()?;
                if usize::from(prefix_len) > family.address_len() * 8 {
                    return Err(ConfigError::InvalidPrefixLength { family, prefix_len });
                }
                let flags = reader.read_u8()? & KNOWN_FLAGS;
                let metric = read_u16(&mut reader)?;
                let address = read_address(&mut reader, family)?;
                let gateway = if flags & ROUTE_GATEWAY_PRESENT != 0 {
                    Some(read_address(&mut reader, family)?)
                } else {
                    None
                };
                Self::Route {
                    destination: IpPrefix {
                        address,
                        prefix_len,
                        flags,
                    },
                    metric,
                    gateway,
                }
            }
            GATEWAY => Self::Gateway(read_tagged_address(&mut reader)?),
            MAX_DATAGRAM_SIZE => {
                Self::MaxDatagramSize(u32::from_be_bytes(read_array(&mut reader)?))
            }
            LEASE_EXPIRY => Self::LeaseExpiry(reader.read_u64()?),
            SERVER_NAME => Self::ServerName(
                core::str::from_utf8(reader.read_bytes()?)
                    .map_err(|_| ConfigError::InvalidString)?,
            ),
            DNS_SERVER => Self::DnsServer {
                address: read_tagged_address(&mut reader)?,
                port: read_u16(&mut reader)?,
            },
            BROADCAST => Self::Broadcast(read_tagged_address(&mut reader)?),
            LINK_LOCAL => Self::LinkLocal(read_tagged_address(&mut reader)?),
            PREFIX => Self::Prefix(IpPrefix::parse(&mut reader)?),
            _ => return Ok(None),
        };
        if !reader.is_empty() {
            return Err(ConfigError::TrailingValueBytes { ty });
        }
        Ok(Some(entry))
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ConfigError> {
        let mut value = Vec::new();
        let ty = match self {
            Self::Require(types) => {
                value.extend_from_slice(types);
                REQUIRE
            }
            Self::Mtu(mtu) => {
                value.extend_from_slice(&mtu.to_be_bytes());
                MTU
            }
            Self::Delivery(delivery) => {
                value.push(delivery.to_u8());
                DELIVERY
            }
            Self::Group(group) => {
                group.encode(&mut value)?;
                GROUP
            }
            Self::Address(prefix) | Self::Prefix(prefix) => {
                prefix.encode_header(&mut value, prefix.flags & KNOWN_FLAGS)?;
                put_address(&mut value, prefix.address);
                if matches!(self, Self::Address(_)) {
                    ADDRESS
                } else {
                    PREFIX
                }
            }
            Self::Route {
                destination,
                metric,
                gateway,
            } => {
                let mut flags = destination.flags & KNOWN_FLAGS & !ROUTE_GATEWAY_PRESENT;
                if let Some(gateway) = gateway {
                    if address_family(*gateway) != address_family(destination.address) {
                        return Err(ConfigError::GatewayFamilyMismatch);
                    }
                    flags |= ROUTE_GATEWAY_PRESENT;
                }
                destination.encode_header(&mut value, flags)?;
                value.extend_from_slice(&metric.to_be_bytes());
                put_address(&mut value, destination.address);
                if let Some(gateway) = gateway {
                    put_address(&mut value, *gateway);
                }
                ROUTE
            }
            Self::Gateway(address) => {
                put_tagged_address(&mut value, *address);
                GATEWAY
            }
            Self::MaxDatagramSize(size) => {
                value.extend_from_slice(&size.to_be_bytes());
                MAX_DATAGRAM_SIZE
            }
            Self::LeaseExpiry(expiry) => {
                value.extend_from_slice(&expiry.to_be_bytes());
                LEASE_EXPIRY
            }
            Self::ServerName(name) => {
                varint::encode_into(name.len() as u64, &mut value)?;
                value.extend_from_slice(name.as_bytes());
                SERVER_NAME
            }
            Self::DnsServer { address, port } => {
                put_tagged_address(&mut value, *address);
                value.extend_from_slice(&port.to_be_bytes());
                DNS_SERVER
            }
            Self::Broadcast(address) => {
                put_tagged_address(&mut value, *address);
                BROADCAST
            }
            Self::LinkLocal(address) => {
                put_tagged_address(&mut value, *address);
                LINK_LOCAL
            }
        };
        varint::encode_into(ty, out)?;
        varint::encode_into(value.len() as u64, out)?;
        out.extend_from_slice(&value);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpConfig<'a> {
    bytes: &'a [u8],
    mtu: Option<u16>,
    delivery: Option<IpDelivery>,
    has_address: bool,
}

impl<'a> IpConfig<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ConfigError> {
        Self::parse_sequence(input, false)
    }

    fn parse_sequence(input: &'a [u8], update: bool) -> Result<Self, ConfigError> {
        if input.len() > MAX_IP_CONFIG_SIZE {
            return Err(ConfigError::TooLarge);
        }
        let mut config = Self {
            bytes: input,
            mtu: None,
            delivery: None,
            has_address: false,
        };
        let mut seen = 0u16;
        let mut required = &[][..];
        let mut groups = 0;
        let mut routes = 0;
        let mut addresses = [0; 2];
        for pair in pairs(input) {
            let (ty, value) = pair?.into_parts();
            if ty == CLEAR {
                if !update {
                    return Err(ConfigError::InvalidClear);
                }
                continue;
            }
            if ty == GROUP {
                count_entry(ty, &mut groups, MAX_GROUPS)?;
                IpGroup::validate(value).map_err(ConfigError::Group)?;
                seen |= 1 << GROUP;
                continue;
            }
            let Some(entry) = IpConfigEntry::parse(ty, value)? else {
                continue;
            };
            let bit = 1 << ty;
            if matches!(
                ty,
                REQUIRE | MTU | DELIVERY | MAX_DATAGRAM_SIZE | LEASE_EXPIRY | SERVER_NAME
            ) && seen & bit != 0
            {
                return Err(ConfigError::Duplicate { ty });
            }
            seen |= bit;
            match entry {
                IpConfigEntry::Require(types) => required = types,
                IpConfigEntry::Mtu(mtu) => config.mtu = Some(mtu),
                IpConfigEntry::Delivery(delivery) => config.delivery = Some(delivery),
                IpConfigEntry::Address(prefix) => {
                    let family = address_family(prefix.address);
                    count_entry(
                        ty,
                        &mut addresses[usize::from(family.to_u8() - 1)],
                        MAX_ADDRESSES_PER_FAMILY,
                    )?;
                    config.has_address = true;
                }
                IpConfigEntry::Route { .. } => count_entry(ty, &mut routes, MAX_ROUTES)?,
                _ => {}
            }
        }
        let mut reader = Reader::new(required);
        while !reader.is_empty() {
            let ty = reader.read_varint()?;
            if ty == 0x01 || ty > PREFIX {
                return Err(ConfigError::UnknownRequired { ty });
            }
            if seen & (1 << ty) == 0 {
                return Err(ConfigError::Missing { ty });
            }
        }
        Ok(config)
    }

    pub fn encode(entries: &[IpConfigEntry<'_>], out: &mut Vec<u8>) -> Result<(), ConfigError> {
        let mut encoded = Vec::new();
        for entry in entries {
            entry.encode(&mut encoded)?;
        }
        IpConfig::parse(&encoded)?;
        out.extend_from_slice(&encoded);
        Ok(())
    }

    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    pub const fn mtu(self) -> Option<u16> {
        self.mtu
    }

    pub const fn delivery(self) -> Option<IpDelivery> {
        self.delivery
    }

    pub fn reliable_mtu(self) -> Result<u16, ConfigError> {
        match self.flow_parameters()? {
            (mtu, IpDelivery::Reliable) => Ok(mtu),
            (_, delivery) => Err(ConfigError::InvalidDelivery(delivery.to_u8())),
        }
    }

    pub fn flow_parameters(self) -> Result<(u16, IpDelivery), ConfigError> {
        let mtu = self.mtu.ok_or(ConfigError::Missing { ty: MTU })?;
        let delivery = self.delivery.ok_or(ConfigError::Missing { ty: DELIVERY })?;
        if !self.has_address {
            return Err(ConfigError::Missing { ty: ADDRESS });
        }
        Ok((mtu, delivery))
    }

    pub fn entries(self) -> impl Iterator<Item = Result<IpConfigEntry<'a>, ConfigError>> + 'a {
        pairs(self.bytes).filter_map(|pair| {
            let pair = match pair {
                Ok(pair) => pair,
                Err(error) => return Some(Err(error.into())),
            };
            IpConfigEntry::parse(pair.ty(), pair.value()).transpose()
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpConfigUpdate<'a>(IpConfig<'a>);

impl<'a> IpConfigUpdate<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ConfigError> {
        let config = IpConfig::parse_sequence(input, true)?;
        Self::changed_types(input)?;
        Ok(Self(config))
    }

    pub fn encode(
        entries: &[IpConfigEntry<'_>],
        clear: &[u64],
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        let mut encoded = Vec::new();
        IpConfig::encode(entries, &mut encoded)?;
        if !clear.is_empty() {
            let mut value = Vec::new();
            for &ty in clear {
                varint::encode_into(ty, &mut value)?;
            }
            append_pair(&mut encoded, CLEAR, &value)?;
        }
        IpConfigUpdate::parse(&encoded)?;
        out.extend_from_slice(&encoded);
        Ok(())
    }

    pub const fn as_bytes(self) -> &'a [u8] {
        self.0.as_bytes()
    }

    pub const fn delivery(self) -> Option<IpDelivery> {
        self.0.delivery()
    }

    pub fn apply(self, current: IpConfig<'_>) -> Result<Vec<u8>, ConfigError> {
        let (_, delivery) = current.flow_parameters()?;
        if let Some(updated) = self.delivery()
            && updated != delivery
        {
            return Err(ConfigError::InvalidDelivery(updated.to_u8()));
        }
        let changed = Self::changed_types(self.as_bytes())?;
        let mut merged = Vec::new();
        for pair in pairs(current.as_bytes()) {
            let (ty, value) = pair?.into_parts();
            if !changed.contains(&ty) {
                append_pair(&mut merged, ty, value)?;
            }
        }
        for pair in pairs(self.as_bytes()) {
            let (ty, value) = pair?.into_parts();
            if ty != CLEAR {
                append_pair(&mut merged, ty, value)?;
            }
        }
        IpConfig::parse(&merged)?.flow_parameters()?;
        Ok(merged)
    }

    fn changed_types(input: &[u8]) -> Result<BTreeSet<u64>, ConfigError> {
        let mut replaced = BTreeSet::new();
        let mut cleared = BTreeSet::new();
        for pair in pairs(input) {
            let (ty, value) = pair?.into_parts();
            if ty != CLEAR {
                replaced.insert(ty);
                continue;
            }
            if value.is_empty() || !cleared.is_empty() {
                return Err(ConfigError::InvalidClear);
            }
            let mut reader = Reader::new(value);
            while !reader.is_empty() {
                let target = reader.read_varint()?;
                if matches!(target, MTU | DELIVERY | ADDRESS | CLEAR) || !cleared.insert(target) {
                    return Err(ConfigError::InvalidClear);
                }
            }
        }
        if !replaced.is_disjoint(&cleared) {
            return Err(ConfigError::InvalidClear);
        }
        replaced.append(&mut cleared);
        Ok(replaced)
    }
}

fn append_pair(out: &mut Vec<u8>, ty: u64, value: &[u8]) -> Result<(), ConfigError> {
    let length = value.len() as u64;
    if out.len() + varint::encoded_len(ty) + varint::encoded_len(length) + value.len()
        > MAX_IP_CONFIG_SIZE
    {
        return Err(ConfigError::TooLarge);
    }
    varint::encode_into(ty, out)?;
    varint::encode_into(length, out)?;
    out.extend_from_slice(value);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Read(ReadError),
    Encode(EncodeError),
    Group(ServiceError),
    Duplicate { ty: u64 },
    Missing { ty: u64 },
    UnknownRequired { ty: u64 },
    TooMany { ty: u64, limit: usize },
    TrailingValueBytes { ty: u64 },
    InvalidDelivery(u8),
    InvalidFamily(u8),
    InvalidMtu(u16),
    InvalidPrefixLength { family: IpFamily, prefix_len: u8 },
    InvalidString,
    GatewayFamilyMismatch,
    InvalidClear,
    TooLarge,
}

impl ConfigError {
    pub const fn code(self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

impl From<ReadError> for ConfigError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<EncodeError> for ConfigError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

impl From<AddressError> for ConfigError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Read(error) => Self::Read(error),
            AddressError::InvalidFamily(value) => Self::InvalidFamily(value),
        }
    }
}

fn count_entry(ty: u64, count: &mut usize, limit: usize) -> Result<(), ConfigError> {
    if *count == limit {
        return Err(ConfigError::TooMany { ty, limit });
    }
    *count += 1;
    Ok(())
}

fn read_mtu(reader: &mut Reader<'_>) -> Result<u16, ConfigError> {
    let mtu = read_u16(reader)?;
    if !valid_mtu(mtu) {
        return Err(ConfigError::InvalidMtu(mtu));
    }
    Ok(mtu)
}

pub(super) fn read_tagged_address(reader: &mut Reader<'_>) -> Result<IpAddr, AddressError> {
    let family = read_family(reader)?;
    Ok(read_address(reader, family)?)
}

pub(super) fn put_tagged_address(out: &mut Vec<u8>, address: IpAddr) {
    out.push(address_family(address).to_u8());
    put_address(out, address);
}
