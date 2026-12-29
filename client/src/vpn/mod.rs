// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

pub mod dns;
pub mod rollback;
pub mod routes;
pub mod tun;

use std::net::IpAddr;

use rin_core::{IpConfig, IpConfigEntry, IpPrefix};

use crate::config::VpnConfig;
use crate::error::ClientError;
use crate::vpn::dns::apply_resolvers;
use crate::vpn::rollback::Journal;
use crate::vpn::routes::{Routes, TunnelRoute, authorised_routes, host_prefix};
use crate::vpn::tun::Tun;

pub struct HostInterface {
    journal: Journal,
    routes: Routes,
    tun: Tun,
}

impl HostInterface {
    pub fn apply(
        config: IpConfig<'_>,
        vpn: &VpnConfig,
        relay_addresses: &[IpAddr],
    ) -> Result<Self, ClientError> {
        let mtu = config.reliable_mtu()?;
        let mut addresses = Vec::new();
        for entry in config.entries() {
            if let IpConfigEntry::Address(prefix) = entry? {
                addresses.push(prefix);
            }
        }
        let tunnel_routes = authorised_routes(config, vpn)?;

        let mut journal = Journal::new();
        let tun = Tun::open(&mut journal, mtu, &addresses)?;
        match configure(
            &mut journal,
            vpn,
            &addresses,
            &tunnel_routes,
            relay_addresses,
        ) {
            Ok(routes) => Ok(Self {
                journal,
                routes,
                tun,
            }),
            Err(error) => {
                journal.rollback();
                Err(error)
            }
        }
    }

    pub const fn tun(&self) -> &Tun {
        &self.tun
    }

    pub fn exclude(&mut self, address: IpAddr) -> Result<(), ClientError> {
        self.routes.exclude(&mut self.journal, host_prefix(address))
    }
}

fn configure(
    journal: &mut Journal,
    vpn: &VpnConfig,
    addresses: &[IpPrefix],
    tunnel_routes: &[TunnelRoute],
    relay_addresses: &[IpAddr],
) -> Result<Routes, ClientError> {
    let mut routes = Routes::install(journal, tunnel_routes)?;
    for address in relay_addresses {
        routes.exclude(journal, host_prefix(*address))?;
    }
    for prefix in &vpn.excluded_prefixes {
        routes.exclude(journal, *prefix)?;
    }
    if tunnel_routes.is_empty() {
        return Ok(routes);
    }

    let resolvers: Vec<IpAddr> = vpn
        .dns_servers
        .iter()
        .copied()
        .filter(|resolver| {
            addresses
                .iter()
                .any(|prefix| prefix.address.is_ipv4() == resolver.is_ipv4())
                && !vpn
                    .excluded_prefixes
                    .iter()
                    .any(|prefix| prefix.contains(*resolver))
        })
        .collect();
    if resolvers.is_empty() {
        return Err(ClientError::NoUsableResolver);
    }
    for resolver in &resolvers {
        routes.pin_resolver(journal, *resolver)?;
    }
    apply_resolvers(journal, &resolvers)?;
    Ok(routes)
}
