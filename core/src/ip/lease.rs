use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::time::Duration;

use crate::time::Instant;

use crate::error::ErrorCode;

use super::{GroupMemberships, IpPacket, IpPacketError, IpPrefix};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeaseExpiry {
    pub lease: Option<u64>,
    pub token: Option<u64>,
}

impl LeaseExpiry {
    pub fn deadline(self) -> Option<u64> {
        self.lease.into_iter().chain(self.token).min()
    }

    pub fn is_expired(self, now_unix_seconds: u64) -> bool {
        self.deadline()
            .is_some_and(|deadline| now_unix_seconds >= deadline)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LeasePolicy<'a> {
    pub mtu: u16,
    pub assigned: &'a [IpPrefix],
    pub remote_prefixes: &'a [IpPrefix],
    pub reserved_client_addresses: &'a [IpAddr],
    pub groups: &'a GroupMemberships,
    pub broadcasts: &'a [Ipv4Addr],
    pub expiry: LeaseExpiry,
    pub check_ipv4_checksum: bool,
}

impl LeasePolicy<'_> {
    pub fn validate_uplink<'a>(
        &self,
        bytes: &'a [u8],
        now_unix_seconds: u64,
    ) -> Result<IpPacket<'a>, LeaseError> {
        let packet = self.validate(bytes, now_unix_seconds)?;
        let destination = packet.destination();
        if !self.is_assigned(packet.source()) {
            return Err(LeaseError::Source);
        }
        if self.is_reserved(destination) {
            return Err(LeaseError::Destination);
        }
        if destination.is_multicast() {
            if !self.groups.contains(destination) {
                return Err(LeaseError::Group);
            }
        } else if let IpAddr::V4(address) = destination
            && self.is_broadcast(address)
        {
            if !self.broadcasts.contains(&address) {
                return Err(LeaseError::Destination);
            }
        } else if !self.is_remote(destination) {
            return Err(LeaseError::Destination);
        }
        Ok(packet)
    }

    pub fn validate_downlink<'a>(
        &self,
        bytes: &'a [u8],
        now_unix_seconds: u64,
    ) -> Result<IpPacket<'a>, LeaseError> {
        let packet = self.validate(bytes, now_unix_seconds)?;
        if self.is_reserved(packet.source()) || !self.is_remote(packet.source()) {
            return Err(LeaseError::Source);
        }
        let destination = packet.destination();
        if destination.is_multicast() {
            if !self.groups.permits_source(destination, packet.source()) {
                return Err(LeaseError::Group);
            }
        } else if let IpAddr::V4(address) = destination
            && self.is_broadcast(address)
        {
            if !self.broadcasts.contains(&address) || self.is_reserved(destination) {
                return Err(LeaseError::Destination);
            }
        } else if !self.is_assigned(destination) {
            return Err(LeaseError::Destination);
        }
        Ok(packet)
    }

    fn validate<'a>(
        &self,
        bytes: &'a [u8],
        now_unix_seconds: u64,
    ) -> Result<IpPacket<'a>, LeaseError> {
        if self.expiry.is_expired(now_unix_seconds) {
            return Err(LeaseError::Expired);
        }
        if bytes.len() > usize::from(self.mtu) {
            return Err(LeaseError::MtuExceeded);
        }
        let packet =
            IpPacket::parse(bytes, self.check_ipv4_checksum).map_err(LeaseError::Packet)?;
        let source = packet.source();
        if source.is_unspecified()
            || source.is_loopback()
            || source.is_multicast()
            || matches!(source, IpAddr::V4(address) if self.is_broadcast(address))
        {
            return Err(LeaseError::Source);
        }
        let destination = packet.destination();
        if destination.is_unspecified() || destination.is_loopback() {
            return Err(LeaseError::Destination);
        }
        Ok(packet)
    }

    fn is_assigned(&self, address: IpAddr) -> bool {
        self.assigned.iter().any(|entry| entry.address == address)
    }

    fn is_reserved(&self, address: IpAddr) -> bool {
        self.is_assigned(address) || self.reserved_client_addresses.contains(&address)
    }

    fn is_remote(&self, address: IpAddr) -> bool {
        self.remote_prefixes
            .iter()
            .any(|entry| entry.contains(address))
    }

    fn is_broadcast(&self, address: Ipv4Addr) -> bool {
        address.is_broadcast()
            || self.broadcasts.contains(&address)
            || self
                .assigned
                .iter()
                .chain(self.remote_prefixes)
                .any(|entry| {
                    let IpAddr::V4(base) = entry.address else {
                        return false;
                    };
                    (1..=30).contains(&entry.prefix_len)
                        && u32::from(address) == (u32::from(base) | (u32::MAX >> entry.prefix_len))
                })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    Expired,
    MtuExceeded,
    Packet(IpPacketError),
    Source,
    Destination,
    Group,
}

impl LeaseError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Expired | Self::Source => ErrorCode::AUTHORIZATION_DENIED,
            Self::MtuExceeded => ErrorCode::IP_MTU_EXCEEDED,
            Self::Packet(error) => error.code(),
            Self::Destination => ErrorCode::POLICY_BLOCKED,
            Self::Group => ErrorCode::IP_GROUP_NOT_ALLOWED,
        }
    }
}

#[derive(Debug)]
pub struct DiagnosticLimiter {
    interval: Duration,
    last: Option<Instant>,
}

impl DiagnosticLimiter {
    pub fn new(interval_ms: NonZeroU64) -> Self {
        Self {
            interval: Duration::from_millis(interval_ms.get()),
            last: None,
        }
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < self.interval)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}
