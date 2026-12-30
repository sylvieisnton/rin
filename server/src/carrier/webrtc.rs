// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rin_core::{CarrierError, RecordLimits};
use str0m::change::SdpOffer;
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc, RtcError};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};

use crate::admission::HandshakeGuard;
use crate::error::ServerError;
use crate::listener::Shared;

use super::{
    CarrierReceiver, CarrierSender, DatagramLink, MessageReceiver, Outbound, SEND_QUEUE_DEPTH,
};

pub(crate) const MAX_OFFER_SIZE: usize = 16_384;
pub(crate) const QUEUED_PACKETS: usize = 512;
const MAX_CANDIDATES: usize = 64;
const MAX_ADDRESSES: usize = 8;
const MAX_DATAGRAM_RECORD_SIZE: usize = 1200;
const DEFAULT_MESSAGE_SIZE: usize = 65_536;
const QUEUED_DATAGRAMS: usize = 256;
const INBOX_LIMIT: usize = 64;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_LINGER: Duration = Duration::from_millis(500);
const DRAIN_POLL: Duration = Duration::from_millis(20);
const RELIABLE_LABEL: &str = "rin-reliable";
const DATAGRAM_LABEL: &str = "rin-datagram";
const MEDIA_PREFIX: &str = "m=";
const DATA_MEDIA_PREFIX: &str = "m=application ";
const CANDIDATE_PREFIX: &str = "a=candidate:";
const MESSAGE_SIZE_PREFIX: &str = "a=max-message-size:";

pub(crate) struct Received {
    pub(crate) data: Vec<u8>,
    pub(crate) from: SocketAddr,
}

#[derive(Default)]
struct Table {
    fragments: HashMap<String, mpsc::Sender<Received>>,
    addresses: HashMap<SocketAddr, String>,
}

#[derive(Default)]
pub(crate) struct Routes {
    table: Mutex<Table>,
}

impl Routes {
    pub(crate) fn by_fragment(&self, fragment: &str) -> Option<mpsc::Sender<Received>> {
        self.table().fragments.get(fragment).cloned()
    }

    pub(crate) fn by_address(&self, address: SocketAddr) -> Option<mpsc::Sender<Received>> {
        let table = self.table();
        let fragment = table.addresses.get(&address)?;
        table.fragments.get(fragment).cloned()
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Registration {
    routes: Arc<Routes>,
    fragment: String,
    addresses: Vec<SocketAddr>,
}

impl Registration {
    fn bind(&mut self, address: SocketAddr) {
        if self.addresses.contains(&address) || self.addresses.len() >= MAX_ADDRESSES {
            return;
        }
        self.addresses.push(address);
        self.routes
            .table()
            .addresses
            .insert(address, self.fragment.clone());
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut table = self.routes.table();
        table.fragments.remove(&self.fragment);
        table
            .addresses
            .retain(|_, fragment| *fragment != self.fragment);
    }
}

pub(crate) struct Peer {
    rtc: Rtc,
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    packets: mpsc::Receiver<Received>,
    registration: Registration,
    reliable: ChannelId,
    datagram: ChannelId,
    message_size: usize,
    open_channels: u8,
    inbox: VecDeque<Vec<u8>>,
    datagrams: Option<mpsc::Sender<Vec<u8>>>,
}

impl Peer {
    pub(crate) fn accept(
        offer: &str,
        candidate: IpAddr,
        socket: Arc<UdpSocket>,
        routes: &Arc<Routes>,
    ) -> Option<(Self, String)> {
        let message_size = check_offer(offer)?;
        let offer = SdpOffer::from_sdp_string(offer).ok()?;
        let local = SocketAddr::new(candidate, socket.local_addr().ok()?.port());

        let mut rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
            .set_ice_lite(true)
            .build(Instant::now().into_std());
        rtc.add_local_candidate(Candidate::host(local, "udp").ok()?);
        let answer = rtc.sdp_api().accept_offer(offer).ok()?.to_sdp_string();

        let mut channels = rtc.direct_api();
        let reliable = channels.create_data_channel(ChannelConfig {
            label: RELIABLE_LABEL.to_owned(),
            negotiated: Some(0),
            ..ChannelConfig::default()
        });
        let datagram = channels.create_data_channel(ChannelConfig {
            label: DATAGRAM_LABEL.to_owned(),
            ordered: false,
            reliability: Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: Some(1),
            ..ChannelConfig::default()
        });
        let fragment = channels.local_ice_credentials().ufrag;

        let (route, packets) = mpsc::channel(QUEUED_PACKETS);
        routes.table().fragments.insert(fragment.clone(), route);
        let peer = Self {
            rtc,
            socket,
            local,
            packets,
            registration: Registration {
                routes: Arc::clone(routes),
                fragment,
                addresses: Vec::new(),
            },
            reliable,
            datagram,
            message_size,
            open_channels: 0,
            inbox: VecDeque::new(),
            datagrams: None,
        };
        Some((peer, answer))
    }

    async fn open(&mut self, stopping: &mut watch::Receiver<bool>) -> Result<bool, ServerError> {
        loop {
            let deadline = self.drain().await?;
            if self.open_channels == 3 {
                return Ok(true);
            }
            tokio::select! {
                packet = self.packets.recv() => match packet {
                    Some(packet) => self.receive(&packet)?,
                    None => return Ok(false),
                },
                () = sleep_until(deadline) => self.timeout()?,
                _ = stopping.changed() => return Ok(false),
            }
        }
    }

    fn receive(&mut self, packet: &Received) -> Result<(), ServerError> {
        if let Ok(receive) = Receive::new(Protocol::Udp, packet.from, self.local, &packet.data) {
            let input = Input::Receive(Instant::now().into_std(), receive);
            self.rtc.handle_input(input)?;
        }
        Ok(())
    }

    fn timeout(&mut self) -> Result<(), ServerError> {
        self.rtc
            .handle_input(Input::Timeout(Instant::now().into_std()))?;
        Ok(())
    }

    fn write(&mut self, channel: ChannelId, message: &[u8]) -> Result<bool, ServerError> {
        let mut channel = self
            .rtc
            .channel(channel)
            .ok_or(ServerError::CarrierClosed)?;
        Ok(channel.write(true, message)?)
    }

    fn buffered(&mut self) -> usize {
        self.rtc
            .channel(self.reliable)
            .map_or(0, |mut channel| channel.buffered_amount())
    }

    async fn drain(&mut self) -> Result<Instant, ServerError> {
        loop {
            match self.rtc.poll_output()? {
                Output::Timeout(deadline) => return Ok(Instant::from_std(deadline)),
                Output::Transmit(transmit) => {
                    self.registration.bind(transmit.destination);
                    let _ = self
                        .socket
                        .send_to(&transmit.contents, transmit.destination)
                        .await;
                }
                Output::Event(Event::ChannelOpen(id, _)) => {
                    if id == self.reliable {
                        self.open_channels |= 1;
                    } else if id == self.datagram {
                        self.open_channels |= 2;
                    }
                }
                Output::Event(Event::ChannelData(data)) => {
                    if !data.binary {
                        return Err(CarrierError::Failed.into());
                    }
                    if data.id == self.reliable {
                        self.inbox.push_back(data.data);
                    } else if data.id == self.datagram
                        && let Some(datagrams) = &self.datagrams
                    {
                        let _ = datagrams.try_send(data.data);
                    }
                }
                Output::Event(Event::ChannelClose(id))
                    if id == self.reliable || id == self.datagram =>
                {
                    return Err(ServerError::CarrierClosed);
                }
                Output::Event(_) => {}
            }
        }
    }

    async fn pump(
        mut self,
        mut outbound: mpsc::Receiver<Outbound>,
        incoming: mpsc::Sender<Vec<u8>>,
        mut outbound_datagrams: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), ServerError> {
        let mut pending: Option<Vec<u8>> = None;
        let mut pending_datagram: Option<Vec<u8>> = None;
        let mut closing: Option<Instant> = None;
        let mut datagrams_open = true;
        loop {
            if let Some(record) = &pending
                && self.write(self.reliable, record)?
            {
                pending = None;
            }
            if let Some(datagram) = &pending_datagram
                && self.write(self.datagram, datagram)?
            {
                pending_datagram = None;
            }
            let deadline = self.drain().await?;
            if closing.is_some() {
                self.inbox.clear();
                if pending.is_none() && self.buffered() == 0 {
                    break;
                }
            }
            let wake = match closing {
                Some(closing) => deadline.min(closing).min(Instant::now() + DRAIN_POLL),
                None => deadline,
            };
            tokio::select! {
                packet = self.packets.recv(), if self.inbox.len() < INBOX_LIMIT => match packet {
                    Some(packet) => self.receive(&packet)?,
                    None => break,
                },
                () = sleep_until(wake) => self.timeout()?,
                message = outbound.recv(), if pending.is_none() && closing.is_none() => {
                    match message {
                        Some(Outbound::Record(record)) => {
                            if record.len() > self.message_size {
                                return Err(CarrierError::MessageTooLarge {
                                    size: record.len(),
                                    limit: self.message_size,
                                }
                                .into());
                            }
                            pending = Some(record);
                        }
                        Some(Outbound::Pong) => {}
                        Some(Outbound::Close(_)) | None => {
                            closing = Some(Instant::now() + CLOSE_LINGER);
                        }
                    }
                }
                datagram = outbound_datagrams.recv(),
                    if datagrams_open && pending_datagram.is_none() => match datagram {
                        Some(datagram) => pending_datagram = Some(datagram),
                        None => datagrams_open = false,
                    },
                permit = incoming.reserve(), if !self.inbox.is_empty() && closing.is_none() => {
                    let Ok(permit) = permit else {
                        break;
                    };
                    if let Some(message) = self.inbox.pop_front() {
                        permit.send(message);
                    }
                }
            }
            if closing.is_some_and(|closing| Instant::now() >= closing) {
                break;
            }
        }
        self.rtc.disconnect();
        self.drain().await?;
        Ok(())
    }
}

pub(crate) async fn serve(
    mut peer: Peer,
    shared: Arc<Shared>,
    address: IpAddr,
    mut stopping: watch::Receiver<bool>,
    handshake: HandshakeGuard,
) {
    let opened = timeout(OPEN_TIMEOUT, peer.open(&mut stopping)).await;
    drop(handshake);
    if !matches!(opened, Ok(Ok(true))) {
        return;
    }

    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (incoming, messages) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (datagram_sender, outbound_datagrams) = mpsc::channel(QUEUED_DATAGRAMS);
    let (incoming_datagrams, datagram_receiver) = mpsc::channel(QUEUED_DATAGRAMS);
    let datagrams = DatagramLink {
        sender: datagram_sender,
        receiver: datagram_receiver,
        send_limit: peer.message_size.min(MAX_DATAGRAM_RECORD_SIZE),
        receive_limit: MAX_DATAGRAM_RECORD_SIZE as u32,
    };
    peer.datagrams = Some(incoming_datagrams);
    let sender = CarrierSender {
        queue,
        writer: tokio::spawn(peer.pump(outbound, incoming, outbound_datagrams)),
    };
    let receiver = CarrierReceiver::Message(MessageReceiver {
        messages,
        limits: RecordLimits::default(),
    });
    shared
        .sessions
        .serve(sender, receiver, None, address, stopping, Some(datagrams))
        .await;
}

impl From<RtcError> for ServerError {
    fn from(error: RtcError) -> Self {
        Self::Rtc(Box::new(error))
    }
}

fn check_offer(offer: &str) -> Option<usize> {
    if offer.len() > MAX_OFFER_SIZE {
        return None;
    }
    let mut media = offer.lines().filter(|line| line.starts_with(MEDIA_PREFIX));
    let has_one_data_section =
        media.next()?.starts_with(DATA_MEDIA_PREFIX) && media.next().is_none();
    let candidates = offer
        .lines()
        .filter(|line| line.starts_with(CANDIDATE_PREFIX))
        .count();
    if !has_one_data_section || candidates > MAX_CANDIDATES {
        return None;
    }
    match offer
        .lines()
        .find_map(|line| line.strip_prefix(MESSAGE_SIZE_PREFIX))
    {
        None => Some(DEFAULT_MESSAGE_SIZE),
        Some(size) => match size.parse() {
            Ok(0) => Some(usize::MAX),
            Ok(size) => Some(size),
            Err(_) => None,
        },
    }
}
