// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::net::IpAddr;

use tokio::net::lookup_host;

use crate::error::ClientError;
use crate::vpn::rollback::{HostCommand, Journal};
use crate::vpn::tun::TUNNEL_NAME;

const ALL_DOMAINS: &str = "~.";

pub fn apply_resolvers(journal: &mut Journal, resolvers: &[IpAddr]) -> Result<(), ClientError> {
    let servers = resolvers.iter().map(ToString::to_string);
    journal.apply(
        HostCommand::new(
            "resolvectl",
            ["dns".to_owned(), TUNNEL_NAME.to_owned()]
                .into_iter()
                .chain(servers),
        ),
        Some(revert_command()),
    )?;
    journal.apply(
        HostCommand::new("resolvectl", ["domain", TUNNEL_NAME, ALL_DOMAINS]),
        None,
    )?;
    journal.apply(
        HostCommand::new("resolvectl", ["default-route", TUNNEL_NAME, "yes"]),
        None,
    )
}

pub fn revert_resolvers(journal: &mut Journal) -> Result<(), ClientError> {
    journal.revert(&revert_command())
}

fn revert_command() -> HostCommand {
    HostCommand::new("resolvectl", ["revert", TUNNEL_NAME])
}

pub async fn resolve_domains(domains: &[String]) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for domain in domains {
        match lookup_host((domain.as_str(), 0)).await {
            Ok(resolved) => addresses.extend(resolved.map(|address| address.ip())),
            Err(error) => eprintln!("rin: cannot resolve excluded domain {domain}: {error}"),
        }
    }
    addresses
}
