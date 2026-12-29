// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::future;
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rin_core::{
    Capsule, CapsuleReader, DiagnosticLimiter, ErrorCode, GroupMemberships, IpDelivery, IpGroup,
    LeaseError,
};
use tokio::sync::mpsc;
use tokio::time::sleep;

use crate::discovery::unix_time;
use crate::services::{Inbound, Input, Outbound};

use super::lease::Lease;
use super::tun::{BATCH_SIZE, SendBatch};
use super::{Packet, control, lock};

const DOWNLINK_CHUNK_SIZE: usize = 65_536;
const QUEUED_CONTROLS: usize = 32;
const DIAGNOSTIC_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(1000).expect("nonzero interval");

struct Shared {
    lease: Lease,
    memberships: Mutex<GroupMemberships>,
    multicast: bool,
}

pub(crate) struct Flow {
    shared: Shared,
    packets: mpsc::Receiver<Packet>,
    greetings: Vec<Vec<u8>>,
}

impl Flow {
    pub(crate) fn new(
        lease: Lease,
        packets: mpsc::Receiver<Packet>,
        multicast: bool,
        requested: &[IpGroup<'_>],
    ) -> Self {
        let memberships = Mutex::default();
        let greetings = requested
            .iter()
            .filter_map(|group| control::join(group, &lease, &memberships, multicast))
            .collect();
        Self {
            shared: Shared {
                lease,
                memberships,
                multicast,
            },
            packets,
            greetings,
        }
    }

    pub(crate) fn configuration(&self, requested: &[IpGroup<'_>]) -> Result<Vec<u8>, ErrorCode> {
        let memberships = lock(&self.shared.memberships);
        let accepted: Vec<_> = requested
            .iter()
            .filter(|group| {
                super::group::address(group.group)
                    .is_some_and(|address| memberships.contains(address))
            })
            .cloned()
            .collect();
        self.shared.lease.configuration(&accepted)
    }

    pub(crate) async fn run(
        self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
    ) -> Result<(), ErrorCode> {
        let Self {
            shared,
            packets,
            greetings,
        } = self;
        let tunnel = shared.lease.tunnel();
        let lost = async {
            match &tunnel {
                Some(tunnel) => tunnel.lost().await,
                None => future::pending().await,
            }
        };
        let (replies, controls) = mpsc::channel(QUEUED_CONTROLS);
        let upload = shared.upload(inbound, replies);
        let download = shared.download(packets, controls, greetings, outbound);
        tokio::pin!(upload, download);
        let forwarding = async {
            tokio::select! {
                uploaded = &mut upload => match uploaded {
                    Ok(()) => download.await,
                    Err(code) => Err(code),
                },
                downloaded = &mut download => match downloaded {
                    Ok(()) => upload.await,
                    Err(code) => Err(code),
                },
            }
        };
        tokio::select! {
            ended = forwarding => ended,
            () = lost => Err(ErrorCode::DESTINATION_UNREACHABLE),
        }
    }
}

impl Shared {
    async fn upload(
        &self,
        inbound: &mut Inbound,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), ErrorCode> {
        let mtu = self.lease.mtu;
        let mut capsules =
            CapsuleReader::new(IpDelivery::Reliable, mtu).map_err(|_| ErrorCode::INTERNAL)?;
        let mut limiter = DiagnosticLimiter::new(DIAGNOSTIC_INTERVAL_MS);
        let mut diagnose = |code| {
            if limiter.allow(Instant::now())
                && let Some(diagnostic) = control::diagnostic(code, mtu)
            {
                let _ = replies.try_send(diagnostic);
            }
        };
        let mut batch = SendBatch::default();

        while let Some(input) = inbound.receive().await {
            let data = match input {
                Input::Data(data) => data,
                Input::Finish => {
                    return capsules.finish().map_err(|_| ErrorCode::INVALID_REQUEST);
                }
            };
            let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
            let mut rest = &data[..];
            loop {
                let reply = match capsules.next_capsule(&mut rest) {
                    Ok(Some(Capsule::Packet(bytes))) => {
                        let checked = self.lease.uplink(bytes, &lock(&self.memberships), now);
                        match checked {
                            Ok(packet) => batch.push(packet.bytes()),
                            Err(LeaseError::Group) => {}
                            Err(_) if is_multicast_destination(bytes) => {}
                            Err(error) => diagnose(error.code()),
                        }
                        None
                    }
                    Ok(Some(Capsule::Control(received))) => {
                        control::apply(&received, &self.lease, &self.memberships, self.multicast)?
                    }
                    Ok(None) => break,
                    Err(error) if error.is_packet_error() => {
                        diagnose(error.code());
                        None
                    }
                    Err(error) => return Err(error.code()),
                };
                if let Some(reply) = reply {
                    let _ = replies.send(reply).await;
                }
                if batch.len() == BATCH_SIZE {
                    let _ = self.lease.gateway.tun.send(&mut batch).await;
                }
            }
            if batch.len() != 0 {
                let _ = self.lease.gateway.tun.send(&mut batch).await;
            }
            inbound.consumed(data.len());
        }
        Ok(())
    }

    async fn download(
        &self,
        mut packets: mpsc::Receiver<Packet>,
        mut controls: mpsc::Receiver<Vec<u8>>,
        greetings: Vec<Vec<u8>>,
        outbound: &mut Outbound,
    ) -> Result<(), ErrorCode> {
        let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
        let remaining = self
            .lease
            .expiry
            .deadline()
            .map_or(Duration::MAX, |deadline| {
                Duration::from_secs(deadline.saturating_sub(now))
            });
        let expired = sleep(remaining);
        tokio::pin!(expired);

        let mut chunk = greetings.concat();
        let mut uploading = true;
        loop {
            if !chunk.is_empty() && !outbound.send(std::mem::take(&mut chunk)).await {
                return Ok(());
            }
            tokio::select! {
                () = &mut expired => {
                    let code = ErrorCode::AUTHORIZATION_DENIED;
                    if let Some(diagnostic) = control::diagnostic(code, self.lease.mtu) {
                        outbound.send(diagnostic).await;
                    }
                    return Err(code);
                }
                reply = controls.recv(), if uploading => match reply {
                    Some(reply) => chunk = reply,
                    None => uploading = false,
                },
                received = packets.recv() => {
                    let mut next = received;
                    let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
                    while let Some(packet) = next {
                        self.encode(&packet, now, &mut chunk);
                        next = (chunk.len() < DOWNLINK_CHUNK_SIZE)
                            .then(|| packets.try_recv().ok())
                            .flatten();
                    }
                }
                () = outbound.stopped() => return Ok(()),
            }
        }
    }

    fn encode(&self, bytes: &[u8], now: u64, chunk: &mut Vec<u8>) {
        let memberships = lock(&self.memberships);
        if let Ok(packet) = self.lease.downlink(bytes, &memberships, now) {
            let _ =
                Capsule::Packet(packet.bytes()).encode(chunk, IpDelivery::Reliable, self.lease.mtu);
        }
    }
}

fn is_multicast_destination(packet: &[u8]) -> bool {
    match packet.first().map(|first| first >> 4) {
        Some(4) => packet.get(16).is_some_and(|octet| octet & 0xf0 == 0xe0),
        Some(6) => packet.get(24) == Some(&0xff),
        _ => false,
    }
}
