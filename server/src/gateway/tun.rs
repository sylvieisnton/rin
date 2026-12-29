// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use crate::error::ServerError;

use super::rollback::HostCommand;

const MAX_PACKET_SIZE: usize = 65_535;
const SEND_BUFFER_SIZE: usize = MAX_PACKET_SIZE + 2 * VIRTIO_NET_HDR_LEN;

pub(super) struct ReceiveBatch {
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
    pub(super) fn packets(&self) -> impl Iterator<Item = &[u8]> {
        self.packets
            .iter()
            .zip(&self.sizes)
            .take(self.count)
            .filter_map(|(packet, size)| packet.get(..*size))
    }
}

pub(super) struct SendBatch {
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
    pub(super) fn push(&mut self, packet: &[u8]) {
        if self.count == self.packets.len() {
            self.packets.push(Vec::with_capacity(SEND_BUFFER_SIZE));
        }
        let buffer = &mut self.packets[self.count];
        buffer.clear();
        buffer.resize(VIRTIO_NET_HDR_LEN, 0);
        buffer.extend_from_slice(packet);
        self.count += 1;
    }

    pub(super) const fn len(&self) -> usize {
        self.count
    }
}

pub(super) struct Tun {
    device: AsyncDevice,
}

impl Tun {
    pub(super) fn open(interface: &str) -> Result<Self, ServerError> {
        let existing = HostCommand::new("ip", ["link", "show", "dev", interface]).run();
        if existing.is_ok() {
            return Err(ServerError::InterfaceExists {
                interface: interface.to_owned(),
            });
        }
        let device = DeviceBuilder::new()
            .name(interface)
            .offload(true)
            .multi_queue(true)
            .build_async()
            .map_err(ServerError::Tunnel)?;
        Ok(Self { device })
    }

    pub(super) async fn receive(&self, batch: &mut ReceiveBatch) -> io::Result<()> {
        batch.count = 0;
        batch.count = self
            .device
            .recv_multiple(&mut batch.frame, &mut batch.packets, &mut batch.sizes, 0)
            .await?;
        Ok(())
    }

    pub(super) async fn send(&self, batch: &mut SendBatch) -> io::Result<()> {
        let count = std::mem::take(&mut batch.count);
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

pub(super) const BATCH_SIZE: usize = IDEAL_BATCH_SIZE;
