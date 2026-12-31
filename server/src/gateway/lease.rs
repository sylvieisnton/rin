// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;
use std::sync::Arc;

use rin_core::{
    ErrorCode, GroupMemberships, IpConfig, IpConfigEntry, IpDelivery, IpGroup, IpPacket, IpPrefix,
    LeaseError, LeaseExpiry, LeasePolicy,
};
use tokio::sync::mpsc;
use tokio::task;

use crate::policy::{is_local, is_public};

use super::config::{LeaseConfig, host_prefix};
use super::upstream::Tunnel;
use super::{Gateway, Packet, routes};

const ICMPV4: u8 = 1;
const ICMPV6: u8 = 58;
const IPV6_HEADER_SIZE: usize = 40;

pub(crate) struct Lease {
    pub(super) gateway: Arc<Gateway>,
    pub(super) config: Arc<LeaseConfig>,
    name: String,
    assigned: Vec<IpPrefix>,
    pub(super) mtu: u16,
    pub(super) expiry: LeaseExpiry,
}

impl Lease {
    pub(crate) async fn open(
        gateway: &Arc<Gateway>,
        name: &str,
        requested_mtu: Option<u16>,
        token_expiry: Option<u64>,
        now: u64,
    ) -> Result<(Self, mpsc::Receiver<Packet>), ErrorCode> {
        let config = gateway
            .config
            .leases
            .get(name)
            .cloned()
            .ok_or(ErrorCode::IP_ADDRESS_NOT_AVAILABLE)?;
        let packets = gateway
            .attach(name)
            .ok_or(ErrorCode::IP_ADDRESS_NOT_AVAILABLE)?;
        let lease = Self {
            gateway: Arc::clone(gateway),
            name: name.to_owned(),
            assigned: config.addresses.iter().copied().map(host_prefix).collect(),
            mtu: requested_mtu
                .filter(|&mtu| mtu != 0)
                .map_or(config.mtu, |mtu| mtu.min(config.mtu)),
            expiry: LeaseExpiry {
                lease: config
                    .lifetime_seconds
                    .map(|lifetime| now.saturating_add(lifetime)),
                token: token_expiry,
            },
            config,
        };
        if let Some(tunnel) = lease.tunnel()
            && !tunnel.establish().await
        {
            return Err(ErrorCode::DESTINATION_UNREACHABLE);
        }
        lease.limit_route().await?;
        Ok((lease, packets))
    }

    pub(super) fn tunnel(&self) -> Option<Tunnel> {
        let upstream = self.gateway.upstreams.get(self.config.upstream.as_ref()?)?;
        Some(Tunnel::new(upstream, &self.config.addresses, self.mtu))
    }

    async fn limit_route(&self) -> Result<(), ErrorCode> {
        let interface = self.gateway.config.interface.clone();
        let config = Arc::clone(&self.config);
        let mtu = self.mtu;
        let limited =
            task::spawn_blocking(move || routes::set_lease_mtu(&interface, &config.addresses, mtu));
        match limited.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                eprintln!("rin-server: {error}");
                Err(ErrorCode::INTERNAL)
            }
            Err(_) => Err(ErrorCode::INTERNAL),
        }
    }

    pub(crate) fn configuration(
        &self,
        delivery: IpDelivery,
        groups: &[IpGroup<'_>],
    ) -> Result<Vec<u8>, ErrorCode> {
        let config = &self.config;
        let mut entries = vec![
            IpConfigEntry::Mtu(self.mtu),
            IpConfigEntry::Delivery(delivery),
        ];
        entries.extend(self.assigned.iter().copied().map(IpConfigEntry::Address));
        entries.extend(
            config
                .routes
                .iter()
                .map(|&destination| IpConfigEntry::Route {
                    destination,
                    metric: 0,
                    gateway: None,
                }),
        );
        entries.extend(
            self.gateway
                .config
                .addresses
                .iter()
                .filter(|&&address| self.has_family(address))
                .map(|&address| IpConfigEntry::Gateway(address)),
        );
        entries.extend(
            config
                .dns_servers
                .iter()
                .map(|server| IpConfigEntry::DnsServer {
                    address: server.ip(),
                    port: server.port(),
                }),
        );
        entries.extend(
            config
                .broadcasts
                .iter()
                .map(|&address| IpConfigEntry::Broadcast(address.into())),
        );
        entries.extend(self.expiry.deadline().map(IpConfigEntry::LeaseExpiry));
        entries.extend(groups.iter().cloned().map(IpConfigEntry::Group));

        let mut encoded = Vec::new();
        IpConfig::encode(&entries, &mut encoded).map_err(|_| ErrorCode::INTERNAL)?;
        Ok(encoded)
    }

    pub(super) fn has_family(&self, address: IpAddr) -> bool {
        self.config
            .addresses
            .iter()
            .any(|assigned| assigned.is_ipv4() == address.is_ipv4())
    }

    pub(super) fn uplink<'a>(
        &self,
        bytes: &'a [u8],
        groups: &GroupMemberships,
        now: u64,
    ) -> Result<IpPacket<'a>, LeaseError> {
        let packet = self.policy(groups).validate_uplink(bytes, now)?;
        let destination = packet.destination();
        if !destination.is_multicast()
            && !self.is_broadcast(destination)
            && !self.reachable(destination)
        {
            return Err(LeaseError::Destination);
        }
        Ok(packet)
    }

    pub(super) fn downlink<'a>(
        &self,
        bytes: &'a [u8],
        groups: &GroupMemberships,
        now: u64,
    ) -> Result<IpPacket<'a>, LeaseError> {
        let packet = self.policy(groups).validate_downlink(bytes, now)?;
        if !self.reachable(packet.source()) && !is_icmp_error(bytes) {
            return Err(LeaseError::Source);
        }
        Ok(packet)
    }

    fn policy<'a>(&'a self, groups: &'a GroupMemberships) -> LeasePolicy<'a> {
        LeasePolicy {
            mtu: self.mtu,
            assigned: &self.assigned,
            remote_prefixes: &self.config.routes,
            reserved_client_addresses: &self.gateway.reserved,
            groups,
            broadcasts: &self.config.broadcasts,
            expiry: self.expiry,
            check_ipv4_checksum: true,
        }
    }

    fn is_broadcast(&self, address: IpAddr) -> bool {
        matches!(address, IpAddr::V4(address)
            if address.is_broadcast() || self.config.broadcasts.contains(&address))
    }

    fn reachable(&self, address: IpAddr) -> bool {
        (is_public(address) && !is_local(address))
            || self
                .config
                .exceptions
                .iter()
                .any(|exception| exception.contains(address))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.gateway.detach(&self.name);
    }
}

fn is_icmp_error(packet: &[u8]) -> bool {
    match packet.first().map(|first| first >> 4) {
        Some(4) => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let first_fragment = packet
                .get(6..8)
                .is_some_and(|flags| u16::from_be_bytes([flags[0], flags[1]]) & 0x1fff == 0);
            first_fragment
                && packet.get(9) == Some(&ICMPV4)
                && matches!(packet.get(header), Some(3 | 11 | 12))
        }
        Some(6) => {
            packet.get(6) == Some(&ICMPV6) && matches!(packet.get(IPV6_HEADER_SIZE), Some(1..=4))
        }
        _ => false,
    }
}
