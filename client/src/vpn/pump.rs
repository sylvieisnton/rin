// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::cell::RefCell;
use std::time::Duration;

use rin_core::{Capsule, CapsuleReader, IpDelivery, LeaseError};

use crate::error::ClientError;
use crate::services::ServiceReceiver;
use crate::session::StreamSender;
use crate::vpn::control::{Lease, unix_time};
use crate::vpn::dns::resolve_domains;
use crate::vpn::tun::Tun;

const MAX_PACKET_SIZE: usize = 65_535;
const DOMAIN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(1);

pub(super) async fn uplink(
    tun: &Tun,
    lease: &RefCell<Lease>,
    sender: &mut StreamSender,
) -> Result<(), ClientError> {
    let mut packet = vec![0; MAX_PACKET_SIZE];
    loop {
        let length = tun
            .receive(&mut packet)
            .await
            .map_err(ClientError::Tunnel)?;
        let Some(packet) = packet.get(..length) else {
            continue;
        };
        let mtu = {
            let mut lease = lease.borrow_mut();
            match lease.check_uplink(packet) {
                Ok(()) => lease.mtu(),
                Err(LeaseError::MtuExceeded) => {
                    lease.report(|| format!("dropped a {length} byte packet above the MTU"));
                    continue;
                }
                Err(_) => continue,
            }
        };
        let mut capsule = Vec::new();
        Capsule::Packet(packet).encode(&mut capsule, IpDelivery::Reliable, mtu)?;
        sender.send(capsule).await?;
    }
}

pub(super) async fn downlink(
    tun: &Tun,
    lease: &RefCell<Lease>,
    receiver: &mut ServiceReceiver,
) -> Result<(), ClientError> {
    let mut capsules = CapsuleReader::new(IpDelivery::Reliable, lease.borrow().mtu())?;
    while let Some(data) = receiver.receive().await? {
        let mut input = data.as_slice();
        while !input.is_empty() {
            let mut deliver = None;
            match capsules.next_capsule(&mut input) {
                Ok(Some(Capsule::Packet(packet))) => {
                    if lease.borrow().check_downlink(packet).is_ok() {
                        deliver = Some(packet.to_vec());
                    }
                }
                Ok(Some(Capsule::Control(control))) => lease.borrow_mut().apply(control)?,
                Ok(None) => {}
                Err(error) if error.is_packet_error() => {
                    lease
                        .borrow_mut()
                        .report(|| format!("dropped a packet from the relay: {error:?}"));
                }
                Err(error) => return Err(error.into()),
            }
            capsules.set_mtu(lease.borrow().mtu())?;
            if let Some(packet) = deliver
                && let Err(error) = tun.send(&packet).await
            {
                lease
                    .borrow_mut()
                    .report(|| format!("cannot write to the tunnel interface: {error}"));
            }
        }
    }
    capsules.finish()?;
    Err(ClientError::TunnelClosed)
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
