// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rin_core::{
    Control, DiagnosticLimiter, ErrorCode, GroupFilter, GroupMemberships, GroupStatus, IpConfig,
    IpConfigEntry, IpConfigUpdate, IpDelivery, IpFamily, IpGroup, IpPrefix, LeaseError,
    LeaseExpiry, LeasePolicy,
};

use crate::error::ClientError;
use crate::vpn::HostInterface;

const LOG_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(1_000).unwrap();
const ANY_REMOTE: [IpPrefix; 2] = [
    IpPrefix {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_len: 0,
        flags: 0,
    },
    IpPrefix {
        address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix_len: 0,
        flags: 0,
    },
];

pub(super) struct Lease {
    host: HostInterface,
    config: Vec<u8>,
    mtu: u16,
    delivery: IpDelivery,
    assigned: Vec<IpPrefix>,
    broadcasts: Vec<Ipv4Addr>,
    groups: GroupMemberships,
    joined_groups: Vec<IpAddr>,
    configured_groups: Vec<IpAddr>,
    max_datagram_size: Option<u32>,
    expiry: Option<u64>,
    log: DiagnosticLimiter,
}

impl Lease {
    pub(super) fn new(host: HostInterface, config: Vec<u8>) -> Result<Self, ClientError> {
        let mut lease = Self {
            host,
            config: Vec::new(),
            mtu: 0,
            delivery: IpDelivery::Reliable,
            assigned: Vec::new(),
            broadcasts: Vec::new(),
            groups: GroupMemberships::default(),
            joined_groups: Vec::new(),
            configured_groups: Vec::new(),
            max_datagram_size: None,
            expiry: None,
            log: DiagnosticLimiter::new(LOG_INTERVAL_MS),
        };
        lease.load(config)?;
        Ok(lease)
    }

    pub(super) const fn mtu(&self) -> u16 {
        self.mtu
    }

    pub(super) const fn delivery(&self) -> IpDelivery {
        self.delivery
    }

    pub(super) const fn max_datagram_size(&self) -> Option<u32> {
        self.max_datagram_size
    }

    pub(super) const fn expiry(&self) -> Option<u64> {
        self.expiry
    }

    pub(super) fn host_mut(&mut self) -> &mut HostInterface {
        &mut self.host
    }

    pub(super) fn has_family(&self, address: IpAddr) -> bool {
        self.assigned
            .iter()
            .any(|prefix| prefix.address.is_ipv4() == address.is_ipv4())
    }

    pub(super) fn check_uplink(&self, packet: &[u8]) -> Result<(), LeaseError> {
        self.policy()
            .validate_uplink(packet, unix_time())
            .map(|_| ())
    }

    pub(super) fn check_downlink(&self, packet: &[u8]) -> Result<(), LeaseError> {
        self.policy()
            .validate_downlink(packet, unix_time())
            .map(|_| ())
    }

    pub(super) fn report(&mut self, message: impl FnOnce() -> String) {
        if self.log.allow(Instant::now()) {
            eprintln!("rin: {}", message());
        }
    }

    pub(super) fn apply(&mut self, control: Control<'_>) -> Result<(), ClientError> {
        match control {
            Control::SetMtu(mtu) => {
                let mut update = Vec::new();
                IpConfig::encode(&[IpConfigEntry::Mtu(mtu)], &mut update)?;
                self.update(IpConfigUpdate::parse(&update)?)?;
            }
            Control::ConfigUpdate(update) => self.update(update)?,
            Control::GroupStatus {
                group,
                status,
                code,
            } => match status {
                GroupStatus::Joined => self.joined(group)?,
                GroupStatus::Left => self.left(group)?,
                GroupStatus::Denied | GroupStatus::Error => {
                    self.left(group)?;
                    let code = ErrorCode::from_wire(code);
                    eprintln!("rin: relay refused group {group} with code {code}");
                }
            },
            Control::Diagnostic { code, detail } => {
                let code = ErrorCode::from_wire(code);
                let detail = String::from_utf8_lossy(detail).into_owned();
                self.report(|| format!("relay diagnostic {code}: {detail:?}"));
            }
            Control::JoinGroup(_) | Control::LeaveGroup(_) => {
                return Err(ClientError::UnexpectedControl);
            }
        }
        Ok(())
    }

    fn joined(&mut self, group: IpAddr) -> Result<(), ClientError> {
        self.joined_filtered(group, GroupFilter::Any, Vec::new())
    }

    fn joined_filtered(
        &mut self,
        group: IpAddr,
        filter: GroupFilter,
        sources: Vec<IpAddr>,
    ) -> Result<(), ClientError> {
        if !self.has_family(group) || !self.host.authorises_group(group) {
            return Ok(());
        }
        self.groups.leave(group);
        self.groups.join_filtered(group, filter, sources)?;
        if !self.joined_groups.contains(&group) {
            self.joined_groups.push(group);
        }
        self.host.route_group(group)
    }

    fn left(&mut self, group: IpAddr) -> Result<(), ClientError> {
        self.groups.leave(group);
        self.joined_groups.retain(|joined| *joined != group);
        self.host.unroute_group(group)
    }

    fn update(&mut self, update: IpConfigUpdate<'_>) -> Result<(), ClientError> {
        let config = update.apply(IpConfig::parse(&self.config)?)?;
        self.host.update(IpConfig::parse(&config)?)?;
        self.load(config)
    }

    fn load(&mut self, config: Vec<u8>) -> Result<(), ClientError> {
        let parsed = IpConfig::parse(&config)?;
        (self.mtu, self.delivery) = parsed.flow_parameters()?;
        self.assigned.clear();
        self.broadcasts.clear();
        self.max_datagram_size = None;
        self.expiry = None;
        let mut accepted = Vec::new();
        for entry in parsed.entries() {
            match entry? {
                IpConfigEntry::Address(prefix) => self.assigned.push(prefix),
                IpConfigEntry::Broadcast(IpAddr::V4(address)) => self.broadcasts.push(address),
                IpConfigEntry::MaxDatagramSize(size) => self.max_datagram_size = Some(size),
                IpConfigEntry::LeaseExpiry(expiry) => self.expiry = Some(expiry),
                IpConfigEntry::Group(group) => accepted.extend(parse_group(&group)),
                _ => {}
            }
        }
        self.config = config;
        let orphaned: Vec<IpAddr> = self
            .joined_groups
            .iter()
            .copied()
            .filter(|group| !self.has_family(*group))
            .collect();
        for group in orphaned {
            self.left(group)?;
        }
        let accepted_addresses: Vec<IpAddr> =
            accepted.iter().map(|(address, _, _)| *address).collect();
        for group in std::mem::take(&mut self.configured_groups) {
            if !accepted_addresses.contains(&group) || !self.has_family(group) {
                self.left(group)?;
            }
        }
        for (group, filter, sources) in accepted {
            self.joined_filtered(group, filter, sources)?;
        }
        self.configured_groups = accepted_addresses;
        Ok(())
    }

    fn policy(&self) -> LeasePolicy<'_> {
        LeasePolicy {
            mtu: self.mtu,
            assigned: &self.assigned,
            remote_prefixes: &ANY_REMOTE,
            reserved_client_addresses: &[],
            groups: &self.groups,
            broadcasts: &self.broadcasts,
            expiry: LeaseExpiry {
                lease: self.expiry,
                token: None,
            },
            check_ipv4_checksum: true,
        }
    }
}

pub(super) fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(super) fn join_request<'a>(family: IpFamily, group: &'a [u8]) -> Control<'a> {
    Control::JoinGroup(IpGroup {
        family,
        group,
        filter: GroupFilter::Any,
        sources: Vec::new(),
    })
}

fn parse_group(group: &IpGroup<'_>) -> Option<(IpAddr, GroupFilter, Vec<IpAddr>)> {
    let address = parse_address(group.family, group.group)?;
    let sources = group
        .sources
        .iter()
        .map(|source| parse_address(group.family, source))
        .collect::<Option<Vec<_>>>()?;
    Some((address, group.filter, sources))
}

fn parse_address(family: IpFamily, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        IpFamily::Ipv4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        IpFamily::Ipv6 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
    }
}
