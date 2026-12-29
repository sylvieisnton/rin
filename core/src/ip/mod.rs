mod config;
mod fragment;
mod group;
mod lease;
mod packet;
mod validate;

pub use config::{
    ConfigError, IpConfig, IpConfigEntry, IpConfigUpdate, IpPrefix, MAX_IP_CONFIG_SIZE,
};
#[cfg(feature = "crypto")]
pub(crate) use fragment::MAX_IP_DATAGRAM_PAYLOAD;
pub use fragment::{FragmentError, IpFragment, IpFragmenter, IpReassembler};
pub use group::{GroupMemberships, IpGroup, MAX_GROUPS};
pub use lease::{DiagnosticLimiter, LeaseError, LeaseExpiry, LeasePolicy};
pub use packet::{
    Capsule, CapsuleError, CapsuleReader, Control, ControlError, GroupStatus,
    MAX_CONFIG_UPDATE_SIZE, MAX_CONTROL_SIZE,
};
pub use validate::{IpPacket, IpPacketError};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::codec::{ReadError, Reader};
use crate::service::{DeliveryMode, IpFamily, MIN_INTERFACE_MTU};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpDelivery {
    Reliable,
    Datagram,
}

impl IpDelivery {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match DeliveryMode::from_u8(value) {
            Some(DeliveryMode::Reliable) => Some(Self::Reliable),
            Some(DeliveryMode::DatagramOnly) => Some(Self::Datagram),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Reliable => DeliveryMode::Reliable.to_u8(),
            Self::Datagram => DeliveryMode::DatagramOnly.to_u8(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpFlow<'a> {
    pub flow_id: u64,
    pub lease: &'a str,
    pub delivery: IpDelivery,
}

fn read_family(reader: &mut Reader<'_>) -> Result<IpFamily, AddressError> {
    let value = reader.read_u8()?;
    IpFamily::from_u8(value).ok_or(AddressError::InvalidFamily(value))
}

fn read_address(reader: &mut Reader<'_>, family: IpFamily) -> Result<IpAddr, ReadError> {
    match family {
        IpFamily::Ipv4 => Ok(Ipv4Addr::from(read_array::<4>(reader)?).into()),
        IpFamily::Ipv6 => Ok(Ipv6Addr::from(read_array::<16>(reader)?).into()),
    }
}

fn put_address(out: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(addr) => out.extend_from_slice(&addr.octets()),
        IpAddr::V6(addr) => out.extend_from_slice(&addr.octets()),
    }
}

fn address_family(addr: IpAddr) -> IpFamily {
    match addr {
        IpAddr::V4(_) => IpFamily::Ipv4,
        IpAddr::V6(_) => IpFamily::Ipv6,
    }
}

fn read_array<const N: usize>(reader: &mut Reader<'_>) -> Result<[u8; N], ReadError> {
    let mut value = [0; N];
    value.copy_from_slice(reader.read_exact(N)?);
    Ok(value)
}

fn read_u16(reader: &mut Reader<'_>) -> Result<u16, ReadError> {
    Ok(u16::from_be_bytes(read_array(reader)?))
}

fn valid_mtu(mtu: u16) -> bool {
    mtu >= MIN_INTERFACE_MTU
}

enum AddressError {
    Read(ReadError),
    InvalidFamily(u8),
}

impl From<ReadError> for AddressError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}
