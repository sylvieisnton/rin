// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rin_core::{Capsule, CapsuleReader, IpFragmenter, IpReassembler, LeaseError};

use crate::error::ClientError;
use crate::services::ServiceReceiver;
use crate::session::{DatagramReceiver, DatagramSender, SessionHandle, StreamSender};
use crate::vpn::control::{Lease, unix_time};
use crate::vpn::dns::resolve_domains;
use crate::vpn::tun::{ReceiveBatch, SendBatch, Tun};

const DOMAIN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(1);

pub(super) enum Uplink<'a> {
    Capsules(&'a mut StreamSender),
    Datagrams(DatagramSender),
}

pub(super) async fn uplink(
    tun: &Tun,
    lease: &RefCell<Lease>,
    mut path: Uplink<'_>,
) -> Result<(), ClientError> {
    let mut packet_id = 0;
    let mut batch = ReceiveBatch::default();
    loop {
        tun.receive(&mut batch).await.map_err(ClientError::Tunnel)?;
        let mut capsules = Vec::new();
        for packet in batch.packets() {
            let mtu = {
                let mut lease = lease.borrow_mut();
                match lease.check_uplink(packet) {
                    Ok(()) => lease.mtu(),
                    Err(LeaseError::MtuExceeded) => {
                        let length = packet.len();
                        lease.report(|| format!("dropped a {length} byte packet above the MTU"));
                        continue;
                    }
                    Err(_) => continue,
                }
            };
            match &path {
                Uplink::Capsules(_) => {
                    let delivery = lease.borrow().delivery();
                    Capsule::Packet(packet).encode(&mut capsules, delivery, mtu)?;
                }
                Uplink::Datagrams(sender) => {
                    send_datagrams(sender, lease, packet_id, packet, mtu);
                    packet_id += 1;
                }
            }
        }
        if let Uplink::Capsules(sender) = &mut path
            && !capsules.is_empty()
        {
            sender.send(capsules).await?;
        }
    }
}

fn send_datagrams(
    sender: &DatagramSender,
    lease: &RefCell<Lease>,
    packet_id: u64,
    packet: &[u8],
    mtu: u16,
) {
    if packet.len() <= sender.payload_limit() {
        sender.send(packet.to_vec());
        return;
    }
    let fragments = match IpFragmenter::new(packet_id, packet, mtu, sender.payload_limit()) {
        Ok(fragments) => fragments,
        Err(error) => {
            lease
                .borrow_mut()
                .report(|| format!("cannot fragment a packet: {error:?}"));
            return;
        }
    };
    for fragment in fragments {
        let mut payload = Vec::new();
        if fragment.encode(&mut payload).is_ok() {
            sender.send(payload);
        }
    }
}

pub(super) async fn downlink(
    tun: &Tun,
    lease: &RefCell<Lease>,
    receiver: &mut ServiceReceiver,
    session: &SessionHandle,
    datagram_limit: Option<(u64, Arc<AtomicUsize>)>,
) -> Result<(), ClientError> {
    let (delivery, mtu) = {
        let lease = lease.borrow();
        (lease.delivery(), lease.mtu())
    };
    let mut capsules = CapsuleReader::new(delivery, mtu)?;
    let mut batch = SendBatch::default();
    while let Some(data) = receiver.receive().await? {
        let mut input = data.as_slice();
        while !input.is_empty() {
            match capsules.next_capsule(&mut input) {
                Ok(Some(Capsule::Packet(packet))) => {
                    if lease.borrow().check_downlink(packet).is_ok() {
                        batch.push(packet);
                    }
                }
                Ok(Some(Capsule::Control(control))) => {
                    flush(tun, lease, &mut batch).await;
                    let previous = lease.borrow().max_datagram_size();
                    lease.borrow_mut().apply(control)?;
                    let current = lease.borrow().max_datagram_size();
                    if current != previous
                        && let Some((flow_id, limit)) = &datagram_limit
                    {
                        let updated = session.update_ip_datagram_limit(*flow_id, current).await?;
                        limit.store(updated, Ordering::Relaxed);
                    }
                }
                Ok(None) => {}
                Err(error) if error.is_packet_error() => {
                    lease
                        .borrow_mut()
                        .report(|| format!("dropped a packet from the relay: {error:?}"));
                }
                Err(error) => return Err(error.into()),
            }
            capsules.set_mtu(lease.borrow().mtu())?;
            if batch.is_full() {
                flush(tun, lease, &mut batch).await;
            }
        }
        flush(tun, lease, &mut batch).await;
    }
    capsules.finish()?;
    Err(ClientError::TunnelClosed)
}

pub(super) async fn datagram_downlink(
    tun: &Tun,
    lease: &RefCell<Lease>,
    receiver: Option<DatagramReceiver>,
) -> Result<(), ClientError> {
    let Some(mut receiver) = receiver else {
        return std::future::pending().await;
    };
    let mut reassembler = IpReassembler::default();
    let mut batch = SendBatch::default();
    while let Some(mut payload) = receiver.receive().await {
        loop {
            let mtu = lease.borrow().mtu();
            match reassembler.receive(&payload, mtu, true, Instant::now()) {
                Ok(Some(packet)) => {
                    if lease.borrow().check_downlink(&packet).is_ok() {
                        batch.push(&packet);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    lease
                        .borrow_mut()
                        .report(|| format!("dropped a datagram from the relay: {error:?}"));
                }
            }
            if batch.is_full() {
                break;
            }
            let Some(next) = receiver.try_receive() else {
                break;
            };
            payload = next;
        }
        flush(tun, lease, &mut batch).await;
    }
    Err(ClientError::SessionClosed)
}

async fn flush(tun: &Tun, lease: &RefCell<Lease>, batch: &mut SendBatch) {
    if let Err(error) = tun.send(batch).await {
        lease
            .borrow_mut()
            .report(|| format!("cannot write to the tunnel interface: {error}"));
    }
}

pub(super) async fn refresh_exclusions(
    lease: &RefCell<Lease>,
    domains: &[String],
) -> Result<(), ClientError> {
    if domains.is_empty() {
        return std::future::pending().await;
    }
    loop {
        for address in resolve_domains(domains).await {
            lease.borrow_mut().host_mut().exclude(address)?;
        }
        tokio::time::sleep(DOMAIN_REFRESH_INTERVAL).await;
    }
}

pub(super) async fn expiry(lease: &RefCell<Lease>) -> Result<(), ClientError> {
    loop {
        let expired = lease
            .borrow()
            .expiry()
            .is_some_and(|expiry| unix_time() >= expiry);
        if expired {
            return Err(ClientError::LeaseExpired);
        }
        tokio::time::sleep(EXPIRY_CHECK_INTERVAL).await;
    }
}
