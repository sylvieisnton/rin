// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write;
use std::net::IpAddr;

use crate::error::ServerError;

use super::config::GatewayConfig;
use super::rollback::{HostCommand, Journal};

pub(super) fn install(journal: &mut Journal, config: &GatewayConfig) -> Result<(), ServerError> {
    let table = format!("rin_{}", config.interface);
    let apply = HostCommand::new("nft", ["-f", "-"]).with_input(ruleset(&table, config));
    let remove =
        HostCommand::new("nft", ["-f", "-"]).with_input(format!("delete table inet \"{table}\"\n"));
    journal.apply(&apply, Some(remove))
}

fn ruleset(table: &str, config: &GatewayConfig) -> String {
    let interface = &config.interface;
    let mut input = String::new();
    let mut forward = String::new();
    let mut postrouting = String::new();
    for lease in config.leases.values() {
        for &address in &lease.addresses {
            let family = keyword(address);
            for exception in &lease.exceptions {
                if exception.address.is_ipv4() != address.is_ipv4() {
                    continue;
                }
                let _ = writeln!(
                    input,
                    "iifname \"{interface}\" {family} saddr {address} {family} daddr {}/{} accept",
                    exception.address, exception.prefix_len
                );
            }
            if let Some(upstream) = &lease.upstream {
                let _ = writeln!(
                    forward,
                    "iifname \"{interface}\" {family} saddr {address} oifname != \"{upstream}\" drop"
                );
                let _ = writeln!(
                    forward,
                    "oifname \"{interface}\" {family} daddr {address} iifname != \"{upstream}\" drop"
                );
            }
            if lease.nat {
                let _ = writeln!(
                    postrouting,
                    "{family} saddr {address} oifname != \"{interface}\" masquerade"
                );
            }
        }
    }
    format!(
        "add table inet \"{table}\"
delete table inet \"{table}\"
table inet \"{table}\" {{
chain input {{
type filter hook input priority filter; policy accept;
{input}iifname \"{interface}\" drop
}}
chain forward {{
type filter hook forward priority filter; policy accept;
iifname \"{interface}\" oifname \"{interface}\" drop
{forward}}}
chain postrouting {{
type nat hook postrouting priority srcnat; policy accept;
{postrouting}}}
}}
"
    )
}

const fn keyword(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    }
}
