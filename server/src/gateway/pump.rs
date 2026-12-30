// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::future;
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rin_core::{
    Capsule, CapsuleReader, DiagnosticLimiter, ErrorCode, GroupMemberships, IpDelivery,
    IpFragmenter, IpGroup, IpReassembler, LeaseError,
};
use tokio::sync::mpsc;
use tokio::time::{Instant as TokioInstant, sleep_until, timeout};

use crate::discovery::unix_time;
use crate::services::{DatagramFlow, DatagramSender, Inbound, Input, Outbound};

use super::lease::Lease;
use super::tun::{BATCH_SIZE, SendBatch};
use super::{Packet, control, lock};

const DOWNLINK_CHUNK_SIZE: usize = 65_536;
const QUEUED_CONTROLS: usize = 32;
const DIAGNOSTIC_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(1000).expect("nonzero interval");
const EXPIRY_DIAGNOSTIC_TIMEOUT: Duration = Duration::from_secs(1);

struct Shared {
    lease: Lease,
    memberships: Mutex<GroupMemberships>,
    multicast: bool,
}

pub(crate) struct Flow {
    shared: Shared,
    packets: mpsc::Receiver<Packet>,
    greetings: Vec<Vec<u8>>,
    accepted: Vec<usize>,
    datagrams: Option<DatagramFlow>,
}

impl Flow {
    pub(crate) fn new(
        lease: Lease,
        packets: mpsc::Receiver<Packet>,
        multicast: bool,
        requested: &[IpGroup<'_>],
    ) -> Self {
        let memberships = Mutex::default();
        let mut accepted = BTreeMap::new();
        let mut greetings = Vec::with_capacity(requested.len());
        for (index, group) in requested.iter().enumerate() {
            let (joined, reply) =
                control::join_with_address(group, &lease, &memberships, multicast);
            if let Some(address) = joined {
                accepted.insert(address, index);
            }
            if let Some(reply) = reply {
                greetings.push(reply);
            }
        }
        let mut accepted: Vec<usize> = accepted.into_values().collect();
        accepted.sort_unstable();
        Self {
            shared: Shared {
                lease,
                memberships,
                multicast,
            },
            packets,
            greetings,
            accepted,
            datagrams: None,
        }
    }

    pub(crate) const fn mtu(&self) -> u16 {
        self.shared.lease.mtu
    }

    pub(crate) fn use_datagrams(&mut self, datagrams: DatagramFlow) {
        self.datagrams = Some(datagrams);
    }

    pub(crate) fn configuration(&self, requested: &[IpGroup<'_>]) -> Result<Vec<u8>, ErrorCode> {
        let accepted: Vec<_> = self
            .accepted
            .iter()
            .filter_map(|&index| requested.get(index).cloned())
            .collect();
        let delivery = match self.datagrams {
            Some(_) => IpDelivery::Datagram,
            None => IpDelivery::Reliable,
        };
        self.shared.lease.configuration(delivery, &accepted)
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
            datagrams,
            ..
        } = self;
        let (sender, incoming) = datagrams.map_or((None, None), |datagrams| {
            (Some(datagrams.sender), Some(datagrams.incoming))
        });
        let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
        let expiry_deadline = shared.lease.expiry.deadline().map(|deadline| {
            TokioInstant::now() + Duration::from_secs(deadline.saturating_sub(now))
        });
        let tunnel = shared.lease.tunnel();
        let lost = async {
            match &tunnel {
                Some(tunnel) => tunnel.lost().await,
                None => future::pending().await,
            }
        };
        let (replies, controls) = mpsc::channel(QUEUED_CONTROLS);
        let upload = shared.upload(inbound, incoming, replies);
        let download = shared.download(
            packets,
            controls,
            greetings,
            sender,
            outbound,
            expiry_deadline,
        );
        tokio::pin!(upload, download);
        let forwarding = async {
            tokio::select! {
                uploaded = &mut upload => match uploaded {
                    Ok(()) => download.await,
                    Err(code) => Err(code),
                },
                downloaded = &mut download => match downloaded {
                    Ok(()) => match expiry_deadline {
                        Some(deadline) => tokio::select! {
                            uploaded = &mut upload => uploaded,
                            () = sleep_until(deadline) => Err(ErrorCode::AUTHORIZATION_DENIED),
                        },
                        None => upload.await,
                    },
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
        mut incoming: Option<mpsc::Receiver<Vec<u8>>>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), ErrorCode> {
        let mtu = self.lease.mtu;
        let delivery = match incoming {
            Some(_) => IpDelivery::Datagram,
            None => IpDelivery::Reliable,
        };
        let mut capsules = CapsuleReader::new(delivery, mtu).map_err(|_| ErrorCode::INTERNAL)?;
        let mut reassembler = IpReassembler::default();
        let mut limiter = DiagnosticLimiter::new(DIAGNOSTIC_INTERVAL_MS);
        let mut diagnose = |code| {
            if limiter.allow(Instant::now())
                && let Some(diagnostic) = control::diagnostic(code, mtu)
            {
                let _ = replies.try_send(diagnostic);
            }
        };
        let mut batch = SendBatch::default();

        loop {
            let input = tokio::select! {
                input = inbound.receive() => input,
                Some(first) = next_datagram(&mut incoming) => {
                    let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
                    let mut next = Some(first);
                    while let Some(payload) = next {
                        match reassembler.receive(&payload, mtu, true, Instant::now()) {
                            Ok(Some(packet)) => {
                                self.forward(&packet, now, &mut batch, &mut diagnose);
                            }
                            Ok(None) => {}
                            Err(error) => diagnose(error.code()),
                        }
                        next = (batch.len() < BATCH_SIZE)
                            .then(|| incoming.as_mut()?.try_recv().ok())
                            .flatten();
                    }
                    if batch.len() != 0 {
                        let _ = self.lease.gateway.tun.send(&mut batch).await;
                    }
                    continue;
                }
            };
            let data = match input {
                Some(Input::Data(data)) => data,
                Some(Input::Finish) => {
                    return capsules.finish().map_err(|_| ErrorCode::INVALID_REQUEST);
                }
                None => return Ok(()),
            };
            let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
            let mut rest = &data[..];
            loop {
                let reply = match capsules.next_capsule(&mut rest) {
                    Ok(Some(Capsule::Packet(bytes))) => {
                        self.forward(bytes, now, &mut batch, &mut diagnose);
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
    }

    fn forward(
        &self,
        bytes: &[u8],
        now: u64,
        batch: &mut SendBatch,
        diagnose: &mut impl FnMut(ErrorCode),
    ) {
        let checked = self.lease.uplink(bytes, &lock(&self.memberships), now);
        match checked {
            Ok(packet) => batch.push(packet.bytes()),
            Err(LeaseError::Group) => {}
            Err(_) if is_multicast_destination(bytes) => {}
            Err(error) => diagnose(error.code()),
        }
    }

    async fn download(
        &self,
        mut packets: mpsc::Receiver<Packet>,
        mut controls: mpsc::Receiver<Vec<u8>>,
        greetings: Vec<Vec<u8>>,
        datagrams: Option<DatagramSender>,
        outbound: &mut Outbound,
        expiry_deadline: Option<TokioInstant>,
    ) -> Result<(), ErrorCode> {
        let mut packet_id = 0;
        let expired = async {
            match expiry_deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => future::pending().await,
            }
        };
        tokio::pin!(expired);

        let mut chunk = greetings.concat();
        let mut uploading = true;
        loop {
            if !chunk.is_empty() {
                let sent = tokio::select! {
                    sent = outbound.send(std::mem::take(&mut chunk)) => Some(sent),
                    () = &mut expired => None,
                };
                match sent {
                    Some(true) => {}
                    Some(false) => return Ok(()),
                    None => return Err(ErrorCode::AUTHORIZATION_DENIED),
                }
            }
            tokio::select! {
                () = &mut expired => {
                    let code = ErrorCode::AUTHORIZATION_DENIED;
                    if let Some(diagnostic) = control::diagnostic(code, self.lease.mtu) {
                        let _ = timeout(EXPIRY_DIAGNOSTIC_TIMEOUT, outbound.send(diagnostic)).await;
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
                        match &datagrams {
                            Some(datagrams) => {
                                self.transmit(&packet, now, datagrams, &mut packet_id).await;
                            }
                            None => self.encode(&packet, now, &mut chunk),
                        }
                        next = (datagrams.is_none() && chunk.len() < DOWNLINK_CHUNK_SIZE)
                            .then(|| packets.try_recv().ok())
                            .flatten();
                    }
                }
                () = outbound.stopped() => return Ok(()),
            }
        }
    }

    async fn transmit(
        &self,
        bytes: &[u8],
        now: u64,
        datagrams: &DatagramSender,
        packet_id: &mut u64,
    ) {
        let checked = self.lease.downlink(bytes, &lock(&self.memberships), now);
        let Ok(packet) = checked else {
            return;
        };
        let limit = datagrams.payload_limit();
        if packet.bytes().len() <= limit {
            datagrams.send(packet.bytes().to_vec()).await;
            return;
        }
        let Ok(fragments) = IpFragmenter::new(*packet_id, packet.bytes(), self.lease.mtu, limit)
        else {
            return;
        };
        *packet_id += 1;
        for fragment in fragments {
            let mut payload = Vec::new();
            if fragment.encode(&mut payload).is_ok() {
                datagrams.send(payload).await;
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

async fn next_datagram(incoming: &mut Option<mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match incoming {
        Some(incoming) => incoming.recv().await,
        None => future::pending().await,
    }
}

fn is_multicast_destination(packet: &[u8]) -> bool {
    match packet.first().map(|first| first >> 4) {
        Some(4) => packet.get(16).is_some_and(|octet| octet & 0xf0 == 0xe0),
        Some(6) => packet.get(24) == Some(&0xff),
        _ => false,
    }
}
