// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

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
const TUNNEL_PRIORITY_BASE: u32 = 21002;
const LONGEST_PREFIX: u8 = 128;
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

fn rule_command(family: &str, action: &str, rule: &[&str]) -> HostCommand {
    HostCommand::new(
        "ip",
        [family, "rule", action]
            .into_iter()
            .chain(rule.iter().copied()),
    )
}

fn add_rule(journal: &mut Journal, family: &str, rule: &[&str]) -> Result<(), ClientError> {
    let delete = rule_command(family, "del", rule);
    if journal.contains(&delete) {
        return Ok(());
    }
    let _ = delete.run();
    journal.apply(rule_command(family, "add", rule), Some(delete))
}

fn remove_rule(journal: &mut Journal, family: &str, rule: &[&str]) -> Result<(), ClientError> {
    journal.revert(&rule_command(family, "del", rule))
}

struct TunnelRules {
    family: &'static str,
    destination: String,
    suppressed: String,
    host_priority: String,
    tunnel_priority: String,
}

impl TunnelRules {
    fn new(prefix: IpPrefix) -> Self {
        let priority =
            TUNNEL_PRIORITY_BASE + u32::from(LONGEST_PREFIX.saturating_sub(prefix.prefix_len)) * 2;
        Self {
            family: family(prefix.address),
            destination: format!("{}/{}", prefix.address, prefix.prefix_len),
            suppressed: prefix.prefix_len.to_string(),
            host_priority: priority.to_string(),
            tunnel_priority: (priority + 1).to_string(),
        }
    }

    fn host(&self) -> [&str; 8] {
        [
            "to",
            &self.destination,
            "priority",
            &self.host_priority,
            "lookup",
            "main",
            "suppress_prefixlength",
            &self.suppressed,
        ]
    }

    fn tunnel(&self) -> [&str; 6] {
        [
            "to",
            &self.destination,
            "priority",
            &self.tunnel_priority,
            "lookup",
            TUNNEL_TABLE,
        ]
    }
}

#[derive(Debug, Default)]
pub struct Routes {
    ipv4: bool,
    ipv6: bool,
    excluded: HashSet<(IpAddr, u8)>,
    pinned: HashSet<IpAddr>,
}

impl Routes {
    pub fn install(
        &mut self,
        journal: &mut Journal,
        routes: &[TunnelRoute],
    ) -> Result<(), ClientError> {
        self.ipv4 = routes
            .iter()
            .any(|route| route.destination.address.is_ipv4());
        self.ipv6 = routes
            .iter()
            .any(|route| route.destination.address.is_ipv6());
        let stale: Vec<(IpAddr, u8)> = self
            .excluded
            .iter()
            .copied()
            .filter(|(address, _)| !self.carries(*address))
            .collect();
        for (address, prefix_len) in stale {
            let destination = format!("{address}/{prefix_len}");
            remove_rule(
                journal,
                family(address),
                &[
                    "to",
                    &destination,
                    "priority",
                    EXCLUSION_PRIORITY,
                    "lookup",
                    "main",
                ],
            )?;
            self.excluded.remove(&(address, prefix_len));
        }
        for route in routes {
            add_route(journal, route.destination, route.metric)?;
            let rules = TunnelRules::new(route.destination);
            add_rule(journal, rules.family, &rules.host())?;
            add_rule(journal, rules.family, &rules.tunnel())?;
        }
        Ok(())
    }

    pub fn uninstall(
        &mut self,
        journal: &mut Journal,
        route: TunnelRoute,
        remaining: &[TunnelRoute],
    ) -> Result<(), ClientError> {
        let is_pinned = route.metric == 0
            && route.destination == host_prefix(route.destination.address)
            && self.pinned.contains(&route.destination.address);
        if !is_pinned {
            delete_route(route)?;
        }
        if remaining
            .iter()
            .any(|other| other.destination == route.destination)
        {
            return Ok(());
        }
        let rules = TunnelRules::new(route.destination);
        remove_rule(journal, rules.family, &rules.host())?;
        remove_rule(journal, rules.family, &rules.tunnel())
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

    pub fn pin(&mut self, journal: &mut Journal, address: IpAddr) -> Result<(), ClientError> {
        let prefix = host_prefix(address);
        add_route(journal, prefix, 0)?;
        let destination = format!("{}/{}", prefix.address, prefix.prefix_len);
        add_rule(journal, family(address), &pin_rule(&destination))?;
        self.pinned.insert(address);
        Ok(())
    }

    pub fn unpin(
        &mut self,
        journal: &mut Journal,
        address: IpAddr,
        remaining: &[TunnelRoute],
    ) -> Result<(), ClientError> {
        self.pinned.remove(&address);
        let prefix = host_prefix(address);
        let destination = format!("{}/{}", prefix.address, prefix.prefix_len);
        remove_rule(journal, family(address), &pin_rule(&destination))?;
        let pinned = TunnelRoute {
            destination: prefix,
            metric: 0,
        };
        if remaining.contains(&pinned) {
            return Ok(());
        }
        delete_route(pinned)
    }
}

fn pin_rule(destination: &str) -> [&str; 6] {
    [
        "to",
        destination,
        "priority",
        RESOLVER_PRIORITY,
        "lookup",
        TUNNEL_TABLE,
    ]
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

fn delete_route(route: TunnelRoute) -> Result<(), ClientError> {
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
