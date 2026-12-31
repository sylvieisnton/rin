// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

pub mod control;
pub mod dns;
pub mod pump;
pub mod rollback;
pub mod routes;
pub mod tun;

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rin_core::params::FEATURE_IP_DATAGRAM;
use rin_core::{
    Capsule, ConfigError, DeliveryMode, ErrorCode, IpConfig, IpConfigEntry, IpDelivery, IpFamily,
    IpPrefix, IpRequest,
};

use crate::config::VpnConfig;
use crate::error::ClientError;
use crate::services::{IpStream, request_ip};
use crate::session::{FlowKind, SessionHandle, StreamSender};
use crate::vpn::control::{Lease, join_request};
use crate::vpn::dns::{apply_resolvers, revert_resolvers};
use crate::vpn::rollback::Journal;
use crate::vpn::routes::{Routes, TunnelRoute, authorised_routes, host_prefix};
use crate::vpn::tun::{TUNNEL_NAME, Tun, add_address, delete_address, set_mtu};

pub const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

pub struct HostInterface {
    journal: Journal,
    routes: Routes,
    tun: Arc<Tun>,
    vpn: VpnConfig,
    relay_addresses: Vec<IpAddr>,
    mtu: u16,
    addresses: Vec<IpPrefix>,
    tunnel_routes: Vec<TunnelRoute>,
    resolvers: Vec<IpAddr>,
    groups: Vec<IpAddr>,
    excluded_domains: Vec<IpAddr>,
}

struct Desired {
    mtu: u16,
    addresses: Vec<IpPrefix>,
    tunnel_routes: Vec<TunnelRoute>,
}

impl Desired {
    fn new(config: IpConfig<'_>, vpn: &VpnConfig) -> Result<Self, ClientError> {
        let (mtu, _) = config.flow_parameters()?;
        let mut addresses = Vec::new();
        for entry in config.entries() {
            if let IpConfigEntry::Address(prefix) = entry?
                && !has_address(&addresses, prefix)
            {
                addresses.push(prefix);
            }
        }
        Ok(Self {
            mtu,
            addresses,
            tunnel_routes: authorised_routes(config, vpn)?,
        })
    }
}

impl HostInterface {
    pub fn apply(
        config: IpConfig<'_>,
        vpn: &VpnConfig,
        relay_addresses: &[IpAddr],
    ) -> Result<Self, ClientError> {
        let desired = Desired::new(config, vpn)?;
        let mut journal = Journal::new();
        let tun = Tun::open(&mut journal, desired.mtu, &desired.addresses)?;
        let mut routes = Routes::default();
        let resolvers = match configure(
            &mut journal,
            &mut routes,
            vpn,
            &desired,
            relay_addresses,
            &[],
        ) {
            Ok(resolvers) => resolvers,
            Err(error) => {
                journal.rollback();
                return Err(error);
            }
        };
        Ok(Self {
            journal,
            routes,
            tun: Arc::new(tun),
            vpn: vpn.clone(),
            relay_addresses: relay_addresses.to_vec(),
            mtu: desired.mtu,
            addresses: desired.addresses,
            tunnel_routes: desired.tunnel_routes,
            resolvers,
            groups: Vec::new(),
            excluded_domains: Vec::new(),
        })
    }

    pub fn update(&mut self, config: IpConfig<'_>) -> Result<(), ClientError> {
        let desired = Desired::new(config, &self.vpn)?;
        if desired.mtu != self.mtu {
            set_mtu(&mut self.journal, desired.mtu)?;
        }
        for route in &self.tunnel_routes {
            if !desired.tunnel_routes.contains(route) {
                self.routes
                    .uninstall(&mut self.journal, *route, &desired.tunnel_routes)?;
            }
        }
        let orphaned: Vec<IpAddr> = self
            .groups
            .iter()
            .copied()
            .filter(|group| !has_family(&desired.addresses, *group))
            .collect();
        for group in orphaned {
            self.unroute_group(group)?;
        }
        let retained = usable_resolvers(&self.vpn, &desired, &self.relay_addresses);
        for resolver in &self.resolvers {
            if !retained.contains(resolver) && !self.groups.contains(resolver) {
                self.routes
                    .unpin(&mut self.journal, *resolver, &desired.tunnel_routes)?;
            }
        }
        for address in &self.addresses {
            if !has_address(&desired.addresses, *address) {
                delete_address(*address)?;
            }
        }
        for address in &desired.addresses {
            if !has_address(&self.addresses, *address) {
                add_address(&mut self.journal, *address)?;
            }
        }
        let resolvers = configure(
            &mut self.journal,
            &mut self.routes,
            &self.vpn,
            &desired,
            &self.relay_addresses,
            &self.excluded_domains,
        )?;
        if resolvers.is_empty() {
            revert_resolvers(&mut self.journal)?;
        }
        for group in &self.groups {
            self.routes.pin(&mut self.journal, *group)?;
        }
        self.resolvers = resolvers;
        self.mtu = desired.mtu;
        self.addresses = desired.addresses;
        self.tunnel_routes = desired.tunnel_routes;
        Ok(())
    }

    pub fn tun(&self) -> Arc<Tun> {
        Arc::clone(&self.tun)
    }

    pub fn exclude(&mut self, address: IpAddr) -> Result<(), ClientError> {
        if !self.excluded_domains.contains(&address) {
            self.excluded_domains.push(address);
        }
        self.routes.exclude(&mut self.journal, host_prefix(address))
    }

    pub fn authorises_group(&self, group: IpAddr) -> bool {
        self.vpn.groups.contains(&group)
    }

    pub fn route_group(&mut self, group: IpAddr) -> Result<(), ClientError> {
        self.routes.pin(&mut self.journal, group)?;
        if !self.groups.contains(&group) {
            self.groups.push(group);
        }
        Ok(())
    }

    pub fn unroute_group(&mut self, group: IpAddr) -> Result<(), ClientError> {
        let Some(position) = self.groups.iter().position(|routed| *routed == group) else {
            return Ok(());
        };
        self.groups.remove(position);
        if self.resolvers.contains(&group) {
            return Ok(());
        }
        self.routes
            .unpin(&mut self.journal, group, &self.tunnel_routes)
    }
}

fn has_address(addresses: &[IpPrefix], target: IpPrefix) -> bool {
    addresses
        .iter()
        .any(|prefix| prefix.address == target.address && prefix.prefix_len == target.prefix_len)
}

fn has_family(addresses: &[IpPrefix], address: IpAddr) -> bool {
    addresses
        .iter()
        .any(|prefix| prefix.address.is_ipv4() == address.is_ipv4())
}

impl Drop for HostInterface {
    fn drop(&mut self) {
        self.journal.rollback();
    }
}

fn configure(
    journal: &mut Journal,
    routes: &mut Routes,
    vpn: &VpnConfig,
    desired: &Desired,
    relay_addresses: &[IpAddr],
    extra_exclusions: &[IpAddr],
) -> Result<Vec<IpAddr>, ClientError> {
    routes.install(journal, &desired.tunnel_routes)?;
    for address in relay_addresses {
        routes.exclude(journal, host_prefix(*address))?;
    }
    for prefix in &vpn.excluded_prefixes {
        routes.exclude(journal, *prefix)?;
    }
    for address in extra_exclusions {
        routes.exclude(journal, host_prefix(*address))?;
    }
    if desired.tunnel_routes.is_empty() {
        return Ok(Vec::new());
    }

    let resolvers = usable_resolvers(vpn, desired, relay_addresses);
    if resolvers.is_empty() {
        return Err(ClientError::NoUsableResolver);
    }
    for resolver in &resolvers {
        routes.pin(journal, *resolver)?;
    }
    apply_resolvers(journal, &resolvers)?;
    Ok(resolvers)
}

fn usable_resolvers(vpn: &VpnConfig, desired: &Desired, relay_addresses: &[IpAddr]) -> Vec<IpAddr> {
    if desired.tunnel_routes.is_empty() {
        return Vec::new();
    }
    let mut resolvers = Vec::new();
    for &resolver in &vpn.dns_servers {
        if has_family(&desired.addresses, resolver)
            && !relay_addresses.contains(&resolver)
            && !vpn
                .excluded_prefixes
                .iter()
                .any(|prefix| prefix.contains(resolver))
            && !resolvers.contains(&resolver)
        {
            resolvers.push(resolver);
        }
    }
    resolvers
}

pub async fn run_tunnel(
    session: &SessionHandle,
    vpn: &VpnConfig,
    relay_addresses: &[IpAddr],
    shutdown: impl Future<Output = ()>,
) -> Result<(), ClientError> {
    tokio::pin!(shutdown);
    let request = IpRequest {
        lease: Some(&vpn.lease),
        mtu: vpn.mtu,
        delivery: Some(requested_delivery(session, vpn.delivery)?),
        groups: Vec::new(),
    };
    let stream = tokio::select! {
        stream = tokio::time::timeout(SETUP_TIMEOUT, request_ip(session, &request)) => {
            stream.unwrap_or(Err(ClientError::TunnelTimeout))?
        }
        () = &mut shutdown => return Ok(()),
    };
    let IpStream {
        mut sender,
        mut receiver,
        config,
        flow_id,
    } = stream;

    let (delivery, max_datagram_size) = match validate_config(session, vpn, &config) {
        Ok(parameters) => parameters,
        Err(error) => {
            sender.reset(failure_code(&error));
            return Err(error);
        }
    };
    let datagrams = match delivery {
        IpDelivery::Reliable => None,
        IpDelivery::Datagram => {
            let kind = FlowKind::Ip { max_datagram_size };
            match session
                .register_datagrams(sender.stream_id(), flow_id, kind)
                .await
            {
                Ok(flow) => Some(flow),
                Err(error) => {
                    sender.reset(failure_code(&error));
                    return Err(error);
                }
            }
        }
    };
    let lease = match apply_lease(vpn, relay_addresses, config) {
        Ok(lease) => lease,
        Err(error) => {
            sender.reset(failure_code(&error));
            return Err(error);
        }
    };
    let tun = lease.borrow_mut().host_mut().tun();
    println!("tunnel is up on {TUNNEL_NAME}");

    let ended = async {
        join_groups(&lease, &vpn.groups, &mut sender).await?;
        let (uplink, datagram_receiver, datagram_limit) = match datagrams {
            Some((datagram_sender, datagram_receiver)) => {
                let limit = datagram_sender.limit_handle();
                (
                    pump::Uplink::Datagrams(datagram_sender),
                    Some(datagram_receiver),
                    Some((flow_id, limit)),
                )
            }
            None => (pump::Uplink::Capsules(&mut sender), None, None),
        };
        tokio::select! {
            ended = pump::uplink(&tun, &lease, uplink) => ended,
            ended = pump::downlink(&tun, &lease, &mut receiver, session, datagram_limit) => ended,
            ended = pump::datagram_downlink(&tun, &lease, datagram_receiver) => ended,
            ended = pump::refresh_exclusions(&lease, &vpn.excluded_domains) => ended,
            ended = pump::expiry(&lease) => ended,
            () = session.draining() => Err(ClientError::Draining),
        }
    };
    let ended = tokio::select! {
        ended = ended => ended,
        () = &mut shutdown => Ok(()),
    };
    drop(lease);
    sender.reset(ended.as_ref().err().map_or(ErrorCode::NONE, failure_code));
    ended
}

fn requested_delivery(
    session: &SessionHandle,
    configured: DeliveryMode,
) -> Result<DeliveryMode, ClientError> {
    let available = session.has_datagrams() && session.features() & FEATURE_IP_DATAGRAM != 0;
    match configured {
        DeliveryMode::Auto if available => Ok(DeliveryMode::Auto),
        DeliveryMode::Auto | DeliveryMode::Reliable => Ok(DeliveryMode::Reliable),
        DeliveryMode::DatagramOnly if available => Ok(DeliveryMode::DatagramOnly),
        DeliveryMode::DatagramOnly => Err(ClientError::DatagramTunnelUnavailable),
    }
}

fn validate_config(
    session: &SessionHandle,
    vpn: &VpnConfig,
    config: &[u8],
) -> Result<(IpDelivery, Option<u32>), ClientError> {
    let parsed = IpConfig::parse(config)?;
    let (_, delivery) = parsed.flow_parameters()?;
    let acceptable = match requested_delivery(session, vpn.delivery)? {
        DeliveryMode::Auto => true,
        DeliveryMode::Reliable => delivery == IpDelivery::Reliable,
        DeliveryMode::DatagramOnly => delivery == IpDelivery::Datagram,
    };
    if !acceptable {
        return Err(ConfigError::InvalidDelivery(delivery.to_u8()).into());
    }
    let mut max_datagram_size = None;
    for entry in parsed.entries() {
        if let IpConfigEntry::MaxDatagramSize(size) = entry? {
            max_datagram_size = Some(size);
        }
    }
    Ok((delivery, max_datagram_size))
}

fn apply_lease(
    vpn: &VpnConfig,
    relay_addresses: &[IpAddr],
    config: Vec<u8>,
) -> Result<RefCell<Lease>, ClientError> {
    let parsed = IpConfig::parse(&config)?;
    let host = HostInterface::apply(parsed, vpn, relay_addresses)?;
    Ok(RefCell::new(Lease::new(host, config)?))
}

async fn join_groups(
    lease: &RefCell<Lease>,
    groups: &[IpAddr],
    sender: &mut StreamSender,
) -> Result<(), ClientError> {
    for group in groups {
        let (mtu, delivery) = {
            let lease = lease.borrow();
            if !lease.has_family(*group) {
                continue;
            }
            (lease.mtu(), lease.delivery())
        };
        let (family, address) = match group {
            IpAddr::V4(address) => (IpFamily::Ipv4, address.octets().to_vec()),
            IpAddr::V6(address) => (IpFamily::Ipv6, address.octets().to_vec()),
        };
        let mut capsule = Vec::new();
        Capsule::Control(join_request(family, &address)).encode(&mut capsule, delivery, mtu)?;
        sender.send(capsule).await?;
    }
    Ok(())
}

const fn failure_code(error: &ClientError) -> ErrorCode {
    match error {
        ClientError::IpConfig(_) | ClientError::Capsule(_) | ClientError::UnexpectedControl => {
            ErrorCode::INVALID_REQUEST
        }
        ClientError::Draining => ErrorCode::SHUTTING_DOWN,
        ClientError::HostCommand { .. }
        | ClientError::Tunnel(_)
        | ClientError::NoUsableResolver
        | ClientError::DatagramTunnelUnavailable => ErrorCode::INTERNAL,
        _ => ErrorCode::NONE,
    }
}
