// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

mod config;
mod control;
mod group;
mod lease;
mod nat;
mod pump;
mod rollback;
mod routes;
mod tun;
mod upstream;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rin_core::IpPacket;
use tokio::sync::mpsc;
use tokio::time::sleep;

use crate::error::ServerError;

use rollback::Journal;
use tun::{ReceiveBatch, Tun};
use upstream::Upstream;

pub(crate) use config::{GatewayConfig, RawGateway};
pub(crate) use lease::Lease;
pub(crate) use pump::Flow;

const QUEUED_PACKETS: usize = 512;
const RECEIVE_RETRY_DELAY: Duration = Duration::from_millis(100);

type Packet = Arc<[u8]>;

pub(crate) struct Gateway {
    config: GatewayConfig,
    journal: Mutex<Journal>,
    tun: Tun,
    upstreams: BTreeMap<String, Upstream>,
    owners: BTreeMap<IpAddr, String>,
    reserved: Vec<IpAddr>,
    broadcasts: BTreeSet<Ipv4Addr>,
    attached: Mutex<BTreeMap<String, mpsc::Sender<Packet>>>,
}

impl Gateway {
    pub(crate) fn start(config: GatewayConfig) -> Result<Arc<Self>, ServerError> {
        routes::check_forwarding(&config)?;
        let tun = Tun::open(&config.interface)?;
        let mut journal = Journal::default();
        nat::install(&mut journal, &config)?;
        let upstreams = upstream::install(&mut journal, &config)?;
        routes::configure(&mut journal, &config)?;
        let owners: BTreeMap<_, _> = config
            .leases
            .iter()
            .flat_map(|(name, lease)| {
                lease
                    .addresses
                    .iter()
                    .map(move |&address| (address, name.clone()))
            })
            .collect();
        let broadcasts = config
            .leases
            .values()
            .flat_map(|lease| lease.broadcasts.iter().copied())
            .collect();
        Ok(Arc::new(Self {
            reserved: owners.keys().copied().collect(),
            owners,
            broadcasts,
            upstreams,
            tun,
            journal: Mutex::new(journal),
            attached: Mutex::default(),
            config,
        }))
    }

    pub(crate) async fn dispatch(self: Arc<Self>) {
        let mut batch = ReceiveBatch::default();
        loop {
            if let Err(error) = self.tun.receive(&mut batch).await {
                eprintln!("rin-server: tunnel read failed: {error}");
                sleep(RECEIVE_RETRY_DELAY).await;
                continue;
            }
            for packet in batch.packets() {
                self.deliver(packet);
            }
        }
    }

    pub(crate) fn shutdown(&self) {
        lock(&self.journal).roll_back();
    }

    fn deliver(&self, bytes: &[u8]) {
        let Ok(packet) = IpPacket::parse(bytes, false) else {
            return;
        };
        let destination = packet.destination();
        let shared = destination.is_multicast()
            || matches!(destination, IpAddr::V4(address)
                if address.is_broadcast() || self.broadcasts.contains(&address));
        let attached = lock(&self.attached);
        if shared {
            let packet = Packet::from(bytes);
            for queue in attached.values() {
                let _ = queue.try_send(Arc::clone(&packet));
            }
            return;
        }
        let queue = self
            .owners
            .get(&destination)
            .and_then(|name| attached.get(name));
        if let Some(queue) = queue {
            let _ = queue.try_send(Packet::from(bytes));
        }
    }

    fn attach(&self, name: &str) -> Option<mpsc::Receiver<Packet>> {
        let mut attached = lock(&self.attached);
        if attached.contains_key(name) {
            return None;
        }
        let (queue, packets) = mpsc::channel(QUEUED_PACKETS);
        attached.insert(name.to_owned(), queue);
        Some(packets)
    }

    fn detach(&self, name: &str) {
        lock(&self.attached).remove(name);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
