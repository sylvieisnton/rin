// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::io;

use rin_core::IpPrefix;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::error::ClientError;
use crate::vpn::rollback::{HostCommand, Journal};

pub const TUNNEL_NAME: &str = "rin0";

pub struct Tun {
    device: AsyncDevice,
}

impl Tun {
    pub fn open(
        journal: &mut Journal,
        mtu: u16,
        addresses: &[IpPrefix],
    ) -> Result<Self, ClientError> {
        let device = DeviceBuilder::new()
            .name(TUNNEL_NAME)
            .build_async()
            .map_err(ClientError::Tunnel)?;
        set_mtu(journal, mtu)?;
        for prefix in addresses {
            add_address(journal, *prefix)?;
        }
        Ok(Self { device })
    }

    pub async fn receive(&self, packet: &mut [u8]) -> io::Result<usize> {
        self.device.recv(packet).await
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        self.device.send(packet).await
    }
}

pub fn set_mtu(journal: &mut Journal, mtu: u16) -> Result<(), ClientError> {
    let mtu = mtu.to_string();
    journal.apply(
        HostCommand::new("ip", ["link", "set", "dev", TUNNEL_NAME, "mtu", &mtu, "up"]),
        None,
    )
}

pub fn add_address(journal: &mut Journal, prefix: IpPrefix) -> Result<(), ClientError> {
    let address = format!("{}/{}", prefix.address, prefix.prefix_len);
    let mut arguments = vec!["address", "add", &address, "dev", TUNNEL_NAME];
    if prefix.address.is_ipv6() {
        arguments.push("nodad");
    }
    journal.apply(HostCommand::new("ip", arguments), None)
}

pub fn delete_address(prefix: IpPrefix) -> Result<(), ClientError> {
    let address = format!("{}/{}", prefix.address, prefix.prefix_len);
    HostCommand::new("ip", ["address", "del", &address, "dev", TUNNEL_NAME]).run()
}
