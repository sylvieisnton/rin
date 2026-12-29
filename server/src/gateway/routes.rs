// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::net::IpAddr;

use crate::error::ServerError;

use super::config::{GatewayConfig, host_prefix};
use super::rollback::{HostCommand, Journal};
use super::tun::BATCH_SIZE;

const IPV4_FORWARDING: &str = "net.ipv4.ip_forward";
const IPV6_FORWARDING: &str = "net.ipv6.conf.all.forwarding";

pub(super) const fn family(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    }
}

pub(super) fn cidr(address: IpAddr) -> String {
    let prefix = host_prefix(address);
    format!("{}/{}", prefix.address, prefix.prefix_len)
}

pub(super) fn check_forwarding(config: &GatewayConfig) -> Result<(), ServerError> {
    let addresses = || config.leases.values().flat_map(|lease| &lease.addresses);
    if addresses().any(IpAddr::is_ipv4) {
        require_enabled(IPV4_FORWARDING)?;
    }
    if addresses().any(IpAddr::is_ipv6) {
        require_enabled(IPV6_FORWARDING)?;
    }
    Ok(())
}

fn require_enabled(setting: &'static str) -> Result<(), ServerError> {
    let path = format!("/proc/sys/{}", setting.replace('.', "/"));
    if fs::read_to_string(path).is_ok_and(|value| value.trim() == "1") {
        return Ok(());
    }
    Err(ServerError::ForwardingDisabled { setting })
}

pub(super) fn configure(journal: &mut Journal, config: &GatewayConfig) -> Result<(), ServerError> {
    let interface = config.interface.as_str();
    let segments = BATCH_SIZE.to_string();
    let mtu = config.mtu.to_string();
    journal.apply(
        &HostCommand::new(
            "ip",
            ["link", "set", "dev", interface, "gso_max_segs", &segments],
        ),
        None,
    )?;
    journal.apply(
        &HostCommand::new("ip", ["link", "set", "dev", interface, "mtu", &mtu, "up"]),
        None,
    )?;
    for &address in &config.addresses {
        let prefix = cidr(address);
        let mut arguments = vec!["address", "add", &prefix, "dev", interface];
        if address.is_ipv6() {
            arguments.push("nodad");
        }
        journal.apply(&HostCommand::new("ip", arguments), None)?;
    }
    for lease in config.leases.values() {
        set_lease_mtu(interface, &lease.addresses, lease.mtu)?;
    }
    Ok(())
}

pub(super) fn set_lease_mtu(
    interface: &str,
    addresses: &[IpAddr],
    mtu: u16,
) -> Result<(), ServerError> {
    let mtu = mtu.to_string();
    for &address in addresses {
        let destination = cidr(address);
        HostCommand::new(
            "ip",
            [
                family(address),
                "route",
                "replace",
                &destination,
                "dev",
                interface,
                "mtu",
                &mtu,
            ],
        )
        .run()?;
    }
    Ok(())
}
