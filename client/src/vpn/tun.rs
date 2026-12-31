// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;

use rin_core::IpPrefix;
use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use crate::error::ClientError;
use crate::vpn::rollback::{HostCommand, Journal};

pub const TUNNEL_NAME: &str = "rin0";

const MAX_PACKET_SIZE: usize = 65_535;
const SEND_BUFFER_SIZE: usize = MAX_PACKET_SIZE + 2 * VIRTIO_NET_HDR_LEN;

pub struct ReceiveBatch {
    frame: Vec<u8>,
    packets: Vec<Vec<u8>>,
    sizes: Vec<usize>,
    count: usize,
}

impl Default for ReceiveBatch {
    fn default() -> Self {
        Self {
            frame: vec![0; VIRTIO_NET_HDR_LEN + MAX_PACKET_SIZE],
            packets: (0..IDEAL_BATCH_SIZE)
                .map(|_| vec![0; MAX_PACKET_SIZE])
                .collect(),
            sizes: vec![0; IDEAL_BATCH_SIZE],
            count: 0,
        }
    }
}

impl ReceiveBatch {
    pub fn packets(&self) -> impl Iterator<Item = &[u8]> {
        self.packets
            .iter()
            .zip(&self.sizes)
            .take(self.count)
            .filter_map(|(packet, size)| packet.get(..*size))
    }
}

pub struct SendBatch {
    table: GROTable,
    packets: Vec<Vec<u8>>,
    count: usize,
}

impl Default for SendBatch {
    fn default() -> Self {
        Self {
            table: GROTable::new(),
            packets: Vec::new(),
            count: 0,
        }
    }
}

impl SendBatch {
    pub fn push(&mut self, packet: &[u8]) {
        if self.count == self.packets.len() {
            self.packets.push(Vec::with_capacity(SEND_BUFFER_SIZE));
        }
        let buffer = &mut self.packets[self.count];
        buffer.clear();
        buffer.resize(VIRTIO_NET_HDR_LEN, 0);
        buffer.extend_from_slice(packet);
        self.count += 1;
    }

    pub const fn is_full(&self) -> bool {
        self.count >= IDEAL_BATCH_SIZE
    }
}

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
            .offload(true)
            .build_async()
            .map_err(ClientError::Tunnel)?;
        limit_segments(journal)?;
        set_mtu(journal, mtu)?;
        for prefix in addresses {
            add_address(journal, *prefix)?;
        }
        Ok(Self { device })
    }

    pub async fn receive(&self, batch: &mut ReceiveBatch) -> io::Result<()> {
        batch.count = 0;
        batch.count = self
            .device
            .recv_multiple(&mut batch.frame, &mut batch.packets, &mut batch.sizes, 0)
            .await?;
        Ok(())
    }

    pub async fn send(&self, batch: &mut SendBatch) -> io::Result<()> {
        let count = std::mem::take(&mut batch.count);
        if count == 0 {
            return Ok(());
        }
        self.device
            .send_multiple(
                &mut batch.table,
                &mut batch.packets[..count],
                VIRTIO_NET_HDR_LEN,
            )
            .await?;
        Ok(())
    }
}

fn limit_segments(journal: &mut Journal) -> Result<(), ClientError> {
    let segments = IDEAL_BATCH_SIZE.to_string();
    journal.apply(
        HostCommand::new(
            "ip",
            ["link", "set", "dev", TUNNEL_NAME, "gso_max_segs", &segments],
        ),
        None,
    )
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
    let mut arguments = vec!["address", "replace", &address, "dev", TUNNEL_NAME];
    if prefix.address.is_ipv6() {
        arguments.push("nodad");
    }
    journal.apply(HostCommand::new("ip", arguments), None)
}

pub fn delete_address(prefix: IpPrefix) -> Result<(), ClientError> {
    let address = format!("{}/{}", prefix.address, prefix.prefix_len);
    HostCommand::new("ip", ["address", "del", &address, "dev", TUNNEL_NAME]).run()
}
