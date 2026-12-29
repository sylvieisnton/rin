// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rin_core::IpPrefix;
use rin_core::service::MIN_INTERFACE_MTU;
use serde::Deserialize;

use crate::error::ServerError;

pub(crate) const DEFAULT_INTERFACE: &str = "rin0";
pub(crate) const DEFAULT_MTU: u16 = 1400;
const MAX_INTERFACE_NAME: usize = 15;
const MAX_LEASES: usize = 1024;
const MAX_LEASE_NAME: usize = 255;
const MAX_ADDRESSES_PER_FAMILY: usize = 8;
const MAX_PREFIXES: usize = 256;
const MAX_BROADCASTS: usize = 8;
const MAX_DNS_SERVERS: usize = 8;

#[derive(Debug, Clone)]
pub(crate) struct GatewayConfig {
    pub(crate) interface: String,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) leases: BTreeMap<String, Arc<LeaseConfig>>,
}

#[derive(Debug)]
pub(crate) struct LeaseConfig {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) routes: Vec<IpPrefix>,
    pub(crate) exceptions: Vec<IpPrefix>,
    pub(crate) groups: Vec<IpPrefix>,
    pub(crate) broadcasts: Vec<Ipv4Addr>,
    pub(crate) dns_servers: Vec<SocketAddr>,
    pub(crate) mtu: u16,
    pub(crate) nat: bool,
    pub(crate) lifetime_seconds: Option<u64>,
    pub(crate) upstream: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawGateway {
    interface: Option<String>,
    mtu: Option<u16>,
    #[serde(default)]
    addresses: Vec<IpAddr>,
    leases: Vec<RawLease>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLease {
    name: String,
    addresses: Vec<IpAddr>,
    routes: Vec<String>,
    nat: bool,
    #[serde(default)]
    exceptions: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    broadcasts: Vec<Ipv4Addr>,
    #[serde(default)]
    dns_servers: Vec<SocketAddr>,
    mtu: Option<u16>,
    lifetime_seconds: Option<u64>,
    upstream: Option<String>,
}

impl RawGateway {
    pub(crate) fn validate(self) -> Result<GatewayConfig, ServerError> {
        let interface = self
            .interface
            .unwrap_or_else(|| DEFAULT_INTERFACE.to_owned());
        check_interface(&interface, "gateway.interface")?;
        let mtu = self.mtu.unwrap_or(DEFAULT_MTU);
        if mtu < MIN_INTERFACE_MTU {
            return Err(invalid("gateway.mtu"));
        }
        if self.leases.len() > MAX_LEASES {
            return Err(invalid("gateway.leases"));
        }
        let mut used = BTreeSet::new();
        check_addresses(&self.addresses, &mut used, "gateway.addresses")?;

        let mut leases = BTreeMap::new();
        for lease in self.leases {
            let name = lease.name.clone();
            if name.is_empty() || name == "*" || name.len() > MAX_LEASE_NAME {
                return Err(invalid("lease.name"));
            }
            let lease = lease.validate(&interface, mtu, &mut used)?;
            if leases.insert(name, Arc::new(lease)).is_some() {
                return Err(invalid("lease.name"));
            }
        }
        Ok(GatewayConfig {
            interface,
            mtu,
            addresses: self.addresses,
            leases,
        })
    }
}

impl RawLease {
    fn validate(
        self,
        interface: &str,
        gateway_mtu: u16,
        used: &mut BTreeSet<IpAddr>,
    ) -> Result<LeaseConfig, ServerError> {
        if self.addresses.is_empty() {
            return Err(invalid("lease.addresses"));
        }
        check_addresses(&self.addresses, used, "lease.addresses")?;
        let routes = parse_prefixes(&self.routes, "lease.routes")?;
        let unaddressed = routes.iter().any(|route| {
            !self
                .addresses
                .iter()
                .any(|address| address.is_ipv4() == route.address.is_ipv4())
        });
        if unaddressed {
            return Err(invalid("lease.routes"));
        }
        let groups = parse_prefixes(&self.groups, "lease.groups")?;
        let unicast = groups.iter().any(|group| {
            let minimum = if group.address.is_ipv4() { 4 } else { 8 };
            !group.address.is_multicast() || group.prefix_len < minimum
        });
        if unicast {
            return Err(invalid("lease.groups"));
        }
        if self.broadcasts.len() > MAX_BROADCASTS
            || self.broadcasts.iter().any(Ipv4Addr::is_multicast)
        {
            return Err(invalid("lease.broadcasts"));
        }
        if self.dns_servers.len() > MAX_DNS_SERVERS
            || self
                .dns_servers
                .iter()
                .any(|server| server.port() == 0 || server.ip().is_unspecified())
        {
            return Err(invalid("lease.dns_servers"));
        }
        let mtu = self.mtu.unwrap_or(gateway_mtu);
        if !(MIN_INTERFACE_MTU..=gateway_mtu).contains(&mtu) {
            return Err(invalid("lease.mtu"));
        }
        if self.lifetime_seconds == Some(0) {
            return Err(invalid("lease.lifetime_seconds"));
        }
        if let Some(upstream) = &self.upstream {
            check_interface(upstream, "lease.upstream")?;
            if upstream == interface || upstream == "lo" {
                return Err(invalid("lease.upstream"));
            }
        }
        Ok(LeaseConfig {
            exceptions: parse_prefixes(&self.exceptions, "lease.exceptions")?,
            addresses: self.addresses,
            routes,
            groups,
            broadcasts: self.broadcasts,
            dns_servers: self.dns_servers,
            mtu,
            nat: self.nat,
            lifetime_seconds: self.lifetime_seconds,
            upstream: self.upstream,
        })
    }
}

pub(crate) const fn host_prefix(address: IpAddr) -> IpPrefix {
    let prefix_len = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    IpPrefix {
        address,
        prefix_len,
        flags: 0,
    }
}

const fn invalid(field: &'static str) -> ServerError {
    ServerError::InvalidField { field }
}

fn check_interface(name: &str, field: &'static str) -> Result<(), ServerError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_INTERFACE_NAME
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    if !valid {
        return Err(invalid(field));
    }
    Ok(())
}

fn check_addresses(
    addresses: &[IpAddr],
    used: &mut BTreeSet<IpAddr>,
    field: &'static str,
) -> Result<(), ServerError> {
    let ipv4 = addresses.iter().filter(|address| address.is_ipv4()).count();
    if ipv4 > MAX_ADDRESSES_PER_FAMILY || addresses.len() - ipv4 > MAX_ADDRESSES_PER_FAMILY {
        return Err(invalid(field));
    }
    for &address in addresses {
        let unusable = address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || match address {
                IpAddr::V4(address) => address.is_broadcast() || address.is_link_local(),
                IpAddr::V6(address) => {
                    address.to_ipv4_mapped().is_some() || address.is_unicast_link_local()
                }
            };
        if unusable || !used.insert(address) {
            return Err(invalid(field));
        }
    }
    Ok(())
}

fn parse_prefixes(entries: &[String], field: &'static str) -> Result<Vec<IpPrefix>, ServerError> {
    if entries.len() > MAX_PREFIXES {
        return Err(invalid(field));
    }
    entries
        .iter()
        .map(|entry| parse_prefix(entry).ok_or(invalid(field)))
        .collect()
}

fn parse_prefix(entry: &str) -> Option<IpPrefix> {
    let (address, length) = match entry.split_once('/') {
        Some((address, length)) => (address, Some(length)),
        None => (entry, None),
    };
    let mut prefix = host_prefix(address.parse().ok()?);
    if let Some(length) = length {
        let length: u8 = length.parse().ok()?;
        if length > prefix.prefix_len {
            return None;
        }
        prefix.prefix_len = length;
    }
    let (bits, width) = match prefix.address {
        IpAddr::V4(address) => (u128::from(address.to_bits()), u32::BITS),
        IpAddr::V6(address) => (address.to_bits(), u128::BITS),
    };
    let host_bits = width - u32::from(prefix.prefix_len);
    let canonical = host_bits == 0 || bits.trailing_zeros().min(width) >= host_bits;
    canonical.then_some(prefix)
}
