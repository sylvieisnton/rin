// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rin_core::{IpConfig, IpConfigEntry, IpPrefix};

use crate::config::VpnConfig;
use crate::error::ClientError;
use crate::vpn::rollback::{HostCommand, Journal};
use crate::vpn::tun::TUNNEL_NAME;

const TUNNEL_TABLE: &str = "21065";
const EXCLUSION_PRIORITY: &str = "21000";
const RESOLVER_PRIORITY: &str = "21001";
const LOCAL_PRIORITY: &str = "21002";
const TUNNEL_PRIORITY: &str = "21003";
const BLACKHOLE_ROUTE: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelRoute {
    pub destination: IpPrefix,
    pub metric: u16,
}

pub fn authorised_routes(
    config: IpConfig<'_>,
    vpn: &VpnConfig,
) -> Result<Vec<TunnelRoute>, ClientError> {
    let mut allowed = vpn.routes.clone();
    if vpn.default_route_ipv4 {
        allowed.push(default_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    }
    if vpn.default_route_ipv6 {
        allowed.push(default_prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    let mut routes: Vec<TunnelRoute> = Vec::new();
    for entry in config.entries() {
        let IpConfigEntry::Route {
            destination: offered,
            metric,
            ..
        } = entry?
        else {
            continue;
        };
        if offered.flags & BLACKHOLE_ROUTE != 0 {
            continue;
        }
        for allowed in &allowed {
            let Some(destination) = overlap(offered, *allowed) else {
                continue;
            };
            match routes
                .iter_mut()
                .find(|route| route.destination == destination)
            {
                Some(route) => route.metric = route.metric.min(metric),
                None => routes.push(TunnelRoute {
                    destination,
                    metric,
                }),
            }
        }
    }
    Ok(routes)
}

fn default_prefix(address: IpAddr) -> IpPrefix {
    IpPrefix {
        address,
        prefix_len: 0,
        flags: 0,
    }
}

pub fn host_prefix(address: IpAddr) -> IpPrefix {
    IpPrefix {
        address,
        prefix_len: if address.is_ipv4() { 32 } else { 128 },
        flags: 0,
    }
}

fn overlap(offered: IpPrefix, allowed: IpPrefix) -> Option<IpPrefix> {
    let (narrow, wide) = if offered.prefix_len >= allowed.prefix_len {
        (offered, allowed)
    } else {
        (allowed, offered)
    };
    wide.contains(narrow.address).then(|| network(narrow))
}

fn network(prefix: IpPrefix) -> IpPrefix {
    let length = u32::from(prefix.prefix_len);
    let address = match prefix.address {
        IpAddr::V4(address) => {
            let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
        }
    };
    IpPrefix {
        address,
        prefix_len: prefix.prefix_len,
        flags: 0,
    }
}

const fn family(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    }
}

fn add_rule(journal: &mut Journal, family: &str, rule: &[&str]) -> Result<(), ClientError> {
    let command = |action| {
        HostCommand::new(
            "ip",
            [family, "rule", action]
                .into_iter()
                .chain(rule.iter().copied()),
        )
    };
    if journal.contains(&command("del")) {
        return Ok(());
    }
    let _ = command("del").run();
    journal.apply(command("add"), Some(command("del")))
}

#[derive(Debug, Default)]
pub struct Routes {
    ipv4: bool,
    ipv6: bool,
    excluded: HashSet<(IpAddr, u8)>,
}

impl Routes {
    pub fn install(
        &mut self,
        journal: &mut Journal,
        routes: &[TunnelRoute],
    ) -> Result<(), ClientError> {
        self.ipv4 |= routes
            .iter()
            .any(|route| route.destination.address.is_ipv4());
        self.ipv6 |= routes
            .iter()
            .any(|route| route.destination.address.is_ipv6());
        for route in routes {
            add_route(journal, route.destination, route.metric)?;
        }
        for (family, routed) in [("-4", self.ipv4), ("-6", self.ipv6)] {
            if !routed {
                continue;
            }
            add_rule(
                journal,
                family,
                &[
                    "priority",
                    LOCAL_PRIORITY,
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ],
            )?;
            add_rule(
                journal,
                family,
                &["priority", TUNNEL_PRIORITY, "lookup", TUNNEL_TABLE],
            )?;
        }
        Ok(())
    }

    pub const fn carries(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }

    pub fn exclude(&mut self, journal: &mut Journal, prefix: IpPrefix) -> Result<(), ClientError> {
        let key = (prefix.address, prefix.prefix_len);
        if !self.carries(prefix.address) || self.excluded.contains(&key) {
            return Ok(());
        }
        let destination = format!("{}/{}", prefix.address, prefix.prefix_len);
        add_rule(
            journal,
            family(prefix.address),
            &[
                "to",
                &destination,
                "priority",
                EXCLUSION_PRIORITY,
                "lookup",
                "main",
            ],
        )?;
        self.excluded.insert(key);
        Ok(())
    }

    pub fn pin(&self, journal: &mut Journal, address: IpAddr) -> Result<(), ClientError> {
        let prefix = host_prefix(address);
        add_route(journal, prefix, 0)?;
        let destination = format!("{}/{}", prefix.address, prefix.prefix_len);
        add_rule(
            journal,
            family(address),
            &[
                "to",
                &destination,
                "priority",
                RESOLVER_PRIORITY,
                "lookup",
                TUNNEL_TABLE,
            ],
        )
    }
}

fn add_route(journal: &mut Journal, destination: IpPrefix, metric: u16) -> Result<(), ClientError> {
    let prefix = format!("{}/{}", destination.address, destination.prefix_len);
    let metric = metric.to_string();
    journal.apply(
        HostCommand::new(
            "ip",
            [
                family(destination.address),
                "route",
                "replace",
                &prefix,
                "dev",
                TUNNEL_NAME,
                "table",
                TUNNEL_TABLE,
                "metric",
                &metric,
            ],
        ),
        None,
    )
}

pub fn delete_route(route: TunnelRoute) -> Result<(), ClientError> {
    let destination = route.destination;
    let prefix = format!("{}/{}", destination.address, destination.prefix_len);
    let metric = route.metric.to_string();
    HostCommand::new(
        "ip",
        [
            family(destination.address),
            "route",
            "del",
            &prefix,
            "dev",
            TUNNEL_NAME,
            "table",
            TUNNEL_TABLE,
            "metric",
            &metric,
        ],
    )
    .run()
}
