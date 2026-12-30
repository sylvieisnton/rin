use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::time::Instant;

use crate::carrier::validate_datagram;
use crate::crypto::{CryptoError, init_datagram_secret, next_datagram_secret};
use crate::frame::Direction;
use crate::ip::{IpDelivery, IpFlow, MAX_IP_DATAGRAM_PAYLOAD};
use crate::mux::{Role, StreamId};
use crate::params::{FEATURE_IP, FEATURE_IP_DATAGRAM, FEATURE_UDP_DELIVERY_MODES, SessionParams};
use crate::secure::{
    AEAD_TAG_SIZE, DatagramRecord, ReplayWindow, SecureError, datagram_flow_keys, encrypt_datagram,
    open_datagram,
};
use crate::service::{DeliveryMode, MAX_UDP_PAYLOAD_SIZE, ServiceId};
use crate::varint;

use super::{Session, SessionError, SessionEvent, SessionState};

const MAX_FLOW_IDS: usize = 65_536;
const PACKET_NUMBER_LIMIT: u32 = 1 << 31;
const PREVIOUS_GENERATION_LIFETIME: Duration = Duration::from_secs(30);
const FIXED_RECORD_OVERHEAD: usize = 1 + size_of::<u32>() + AEAD_TAG_SIZE;

pub(super) struct Datagrams {
    send: Epoch,
    receive: ReceiveEpoch,
    previous: Option<(ReceiveEpoch, Instant)>,
    next_receive: Option<ReceiveEpoch>,
    transmitted_generation: u32,
    send_limit: usize,
    receive_limit: u32,
    features: u64,
    flows: HashMap<u64, DatagramFlow>,
    streams: HashMap<StreamId, u64>,
    used_ids: HashSet<u64>,
}

struct DatagramFlow {
    stream_id: StreamId,
    service: ServiceId,
    limit: u32,
    send: Option<SendFlow>,
}

impl DatagramFlow {
    fn accepts_empty(&self) -> bool {
        self.service == ServiceId::UDP
    }
}

struct SendFlow {
    generation: u32,
    key: [u8; 32],
    iv: [u8; 12],
    next_packet: u32,
}

struct ReceiveFlow {
    key: [u8; 32],
    iv: [u8; 12],
    replay: ReplayWindow,
}

struct ReceiveEpoch {
    epoch: Epoch,
    flows: HashMap<u64, ReceiveFlow>,
}

pub(super) struct Epoch {
    generation: u32,
    secret: [u8; 32],
}

impl Epoch {
    fn new(secret: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(Self {
            generation: 0,
            secret: init_datagram_secret(secret)?,
        })
    }

    fn next(&self) -> Result<Self, SecureError> {
        Ok(Self {
            generation: self
                .generation
                .checked_add(1)
                .ok_or(SecureError::GenerationOverflow)?,
            secret: next_datagram_secret(&self.secret)?,
        })
    }
}

impl ReceiveEpoch {
    fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            flows: HashMap::new(),
        }
    }

    fn open(&mut self, record: &DatagramRecord<'_>) -> Result<Vec<u8>, SecureError> {
        use std::collections::hash_map::Entry;

        let flow = match self.flows.entry(record.flow_id()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let (key, iv) = datagram_flow_keys(&self.epoch.secret, record.flow_id())?;
                let mut replay = ReplayWindow::new();
                let payload = open_datagram(record, &key, &iv, &mut replay)?;
                entry.insert(ReceiveFlow { key, iv, replay });
                return Ok(payload);
            }
        };
        open_datagram(record, &flow.key, &flow.iv, &mut flow.replay)
    }
}

impl Datagrams {
    pub(super) fn next_send(&self) -> Result<Epoch, SecureError> {
        self.send.next()
    }

    pub(super) fn advance_send(&mut self, epoch: Epoch) {
        self.send = epoch;
        for flow in self.flows.values_mut() {
            flow.send = None;
        }
    }

    pub(super) fn note_transmitted_update(&mut self) {
        self.transmitted_generation = self.transmitted_generation.saturating_add(1);
    }

    pub(super) fn advance_receive(&mut self, now: Instant) -> Result<(), SecureError> {
        let next = match self.next_receive.take() {
            Some(next) => next,
            None => ReceiveEpoch::new(self.receive.epoch.next()?),
        };
        let previous = std::mem::replace(&mut self.receive, next);
        self.previous = Some((previous, now));
        Ok(())
    }

    pub(super) fn expire_previous(&mut self, now: Instant) {
        if self.previous.as_ref().is_some_and(|(_, since)| {
            now.saturating_duration_since(*since) >= PREVIOUS_GENERATION_LIFETIME
        }) {
            self.previous = None;
        }
    }

    fn retire(&mut self, flow_id: u64) -> bool {
        let Some(flow) = self.flows.remove(&flow_id) else {
            return false;
        };
        self.streams.remove(&flow.stream_id);
        self.receive.flows.remove(&flow_id);
        if let Some(next) = &mut self.next_receive {
            next.flows.remove(&flow_id);
        }
        if let Some((previous, _)) = &mut self.previous {
            previous.flows.remove(&flow_id);
        }
        true
    }

    fn is_udp_stream(&self, stream_id: StreamId) -> bool {
        self.streams
            .get(&stream_id)
            .and_then(|flow_id| self.flows.get(flow_id))
            .is_some_and(|flow| flow.service == ServiceId::UDP)
    }

    fn send_budget(&self, flow_id: u64, service: ServiceId, limit: u32) -> usize {
        let record_limit = self.send_limit.min(limit as usize);
        let overhead = record_overhead(flow_id, u64::from(self.send.generation));
        record_limit
            .saturating_sub(overhead)
            .min(max_payload(service))
    }
}

impl Session {
    pub(super) fn configure_datagrams(
        &mut self,
        local: &SessionParams<'_>,
        peer: &SessionParams<'_>,
    ) -> Result<(), SessionError> {
        let send_limit = peer.max_datagram_size() as usize;
        let receive_limit = local.max_datagram_size();
        if send_limit == 0 || receive_limit == 0 {
            return Ok(());
        }
        let traffic = self
            .traffic
            .ok_or(SessionError::WrongState { state: self.state })?;
        let (send, receive) = match self.role {
            Role::Client => (&traffic.c2s, &traffic.s2c),
            Role::Server => (&traffic.s2c, &traffic.c2s),
        };
        self.datagrams = Some(Datagrams {
            send: Epoch::new(send)?,
            receive: ReceiveEpoch::new(Epoch::new(receive)?),
            previous: None,
            next_receive: None,
            transmitted_generation: 0,
            send_limit,
            receive_limit,
            features: local.feature_bits() & peer.feature_bits(),
            flows: HashMap::new(),
            streams: HashMap::new(),
            used_ids: HashSet::new(),
        });
        Ok(())
    }

    pub fn register_ip_datagram_flow(
        &mut self,
        stream_id: StreamId,
        flow: IpFlow<'_>,
        max_datagram_size: Option<u32>,
    ) -> Result<(), SessionError> {
        if flow.delivery != IpDelivery::Datagram {
            return Err(DatagramError::Unavailable.into());
        }
        self.register_datagram_flow(
            stream_id,
            ServiceId::IP,
            FEATURE_IP | FEATURE_IP_DATAGRAM,
            flow.flow_id,
            max_datagram_size,
        )
    }

    pub fn register_udp_datagram_flow(
        &mut self,
        stream_id: StreamId,
        flow_id: u64,
        delivery: DeliveryMode,
        max_datagram_size: Option<u32>,
    ) -> Result<(), SessionError> {
        let required_features = match delivery {
            DeliveryMode::Auto => 0,
            DeliveryMode::DatagramOnly => FEATURE_UDP_DELIVERY_MODES,
            DeliveryMode::Reliable => return Err(DatagramError::Unavailable.into()),
        };
        self.register_datagram_flow(
            stream_id,
            ServiceId::UDP,
            required_features,
            flow_id,
            max_datagram_size,
        )
    }

    fn register_datagram_flow(
        &mut self,
        stream_id: StreamId,
        service: ServiceId,
        required_features: u64,
        flow_id: u64,
        max_datagram_size: Option<u32>,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::Established {
            return Err(SessionError::WrongState { state: self.state });
        }
        if flow_id > varint::MAX {
            return Err(DatagramError::InvalidFlowId.into());
        }
        let stream = self
            .mux
            .as_ref()
            .and_then(|mux| mux.stream(stream_id))
            .ok_or(DatagramError::ControlStream)?;
        if stream.id.direction() != Direction::Bidirectional
            || stream.send.is_none_or(|send| send.is_closed())
            || stream.recv.is_none_or(|recv| recv.is_closed())
        {
            return Err(DatagramError::ControlStream.into());
        }
        let datagrams = self.datagrams.as_mut().ok_or(DatagramError::Unavailable)?;
        if datagrams.features & required_features != required_features {
            return Err(DatagramError::Unavailable.into());
        }
        if datagrams.used_ids.contains(&flow_id) || datagrams.streams.contains_key(&stream_id) {
            return Err(DatagramError::DuplicateFlow.into());
        }
        if datagrams.used_ids.len() == MAX_FLOW_IDS {
            return Err(DatagramError::FlowLimit.into());
        }
        let limit = max_datagram_size.unwrap_or(u32::MAX);
        if datagrams.send_budget(flow_id, service, limit) == 0
            || limit.min(datagrams.receive_limit) as usize
                <= record_overhead(flow_id, u64::from(datagrams.receive.epoch.generation))
        {
            return Err(DatagramError::Unavailable.into());
        }
        datagrams.used_ids.insert(flow_id);
        datagrams.streams.insert(stream_id, flow_id);
        datagrams.flows.insert(
            flow_id,
            DatagramFlow {
                stream_id,
                service,
                limit,
                send: None,
            },
        );
        Ok(())
    }

    pub fn limit_datagram_send(&mut self, carrier_limit: usize) {
        if let Some(datagrams) = &mut self.datagrams {
            datagrams.send_limit = datagrams.send_limit.min(carrier_limit);
        }
    }

    pub fn update_ip_datagram_limit(
        &mut self,
        flow_id: u64,
        max_datagram_size: Option<u32>,
    ) -> Result<(), SessionError> {
        let datagrams = self.datagrams.as_mut().ok_or(DatagramError::Unavailable)?;
        let service = datagrams
            .flows
            .get(&flow_id)
            .filter(|flow| flow.service == ServiceId::IP)
            .ok_or(DatagramError::UnknownFlow)?
            .service;
        let limit = max_datagram_size.unwrap_or(u32::MAX);
        if datagrams.send_budget(flow_id, service, limit) == 0
            || limit.min(datagrams.receive_limit) as usize
                <= record_overhead(flow_id, u64::from(datagrams.receive.epoch.generation))
        {
            return Err(DatagramError::Unavailable.into());
        }
        if let Some(flow) = datagrams.flows.get_mut(&flow_id) {
            flow.limit = limit;
        }
        Ok(())
    }

    pub fn retire_datagram_flow(&mut self, flow_id: u64) -> bool {
        self.datagrams
            .as_mut()
            .is_some_and(|datagrams| datagrams.retire(flow_id))
    }

    pub(super) fn retire_datagram_stream(&mut self, stream_id: StreamId) {
        if let Some(datagrams) = &mut self.datagrams
            && let Some(&flow_id) = datagrams.streams.get(&stream_id)
        {
            datagrams.retire(flow_id);
        }
    }

    pub(super) fn retire_finished_datagram_stream(&mut self, stream_id: StreamId) {
        let stream_closed = self
            .mux
            .as_ref()
            .and_then(|mux| mux.stream(stream_id))
            .is_none_or(|stream| stream.is_closed());
        if stream_closed
            || self
                .datagrams
                .as_ref()
                .is_some_and(|datagrams| datagrams.is_udp_stream(stream_id))
        {
            self.retire_datagram_stream(stream_id);
        }
    }

    pub fn datagram_payload_limit(&self, flow_id: u64) -> Option<usize> {
        if !self.is_established() {
            return None;
        }
        let datagrams = self.datagrams.as_ref()?;
        let flow = datagrams.flows.get(&flow_id)?;
        if !self.can_send_datagram(flow) {
            return None;
        }
        Some(datagrams.send_budget(flow_id, flow.service, flow.limit))
    }

    pub fn send_datagram(&mut self, flow_id: u64, payload: &[u8]) -> Result<Vec<u8>, SessionError> {
        if !self.is_established() {
            return Err(SessionError::WrongState { state: self.state });
        }
        let datagrams = self.datagrams.as_ref().ok_or(DatagramError::Unavailable)?;
        let flow = datagrams
            .flows
            .get(&flow_id)
            .ok_or(DatagramError::UnknownFlow)?;
        if !self.can_send_datagram(flow) {
            return Err(DatagramError::ControlStream.into());
        }
        let limit = datagrams.send_budget(flow_id, flow.service, flow.limit);
        if payload.is_empty() && !flow.accepts_empty() {
            return Err(DatagramError::EmptyPayload.into());
        }
        if payload.len() > limit {
            return Err(DatagramError::TooLarge {
                size: payload.len(),
                limit,
            }
            .into());
        }
        if datagrams.transmitted_generation != datagrams.send.generation {
            return Err(DatagramError::KeyUpdatePending.into());
        }
        let datagrams = self.datagrams.as_mut().ok_or(DatagramError::Unavailable)?;
        let flow = datagrams
            .flows
            .get_mut(&flow_id)
            .ok_or(DatagramError::UnknownFlow)?;
        if flow.send.is_none() {
            let (key, iv) = datagram_flow_keys(&datagrams.send.secret, flow_id)?;
            flow.send = Some(SendFlow {
                generation: datagrams.send.generation,
                key,
                iv,
                next_packet: 0,
            });
        }
        let send = flow.send.as_mut().ok_or(DatagramError::UnknownFlow)?;
        if send.next_packet >= PACKET_NUMBER_LIMIT {
            return Err(DatagramError::KeyUpdateRequired.into());
        }
        let record = encrypt_datagram(
            flow_id,
            u64::from(send.generation),
            send.next_packet,
            &send.key,
            &send.iv,
            payload,
        )?;
        send.next_packet += 1;
        Ok(record)
    }

    fn can_send_datagram(&self, flow: &DatagramFlow) -> bool {
        self.mux
            .as_ref()
            .and_then(|mux| mux.stream(flow.stream_id))
            .and_then(|stream| stream.send)
            .is_some_and(|send| !send.is_closed())
    }

    pub fn receive_datagram(&mut self, input: &[u8]) -> Result<Option<SessionEvent>, SessionError> {
        if !self.is_established() {
            return Ok(None);
        }
        let Some(datagrams) = &mut self.datagrams else {
            return Ok(None);
        };
        datagrams.expire_previous(Instant::now());
        if validate_datagram(input, datagrams.receive_limit).is_err() {
            return Ok(None);
        }
        let Ok(record) = DatagramRecord::parse(input) else {
            return Ok(None);
        };
        let flow_id = record.flow_id();
        let Some(flow) = datagrams.flows.get(&flow_id) else {
            return Ok(None);
        };
        let accepts_empty = flow.accepts_empty();
        let plaintext_len = record.ciphertext().len() - AEAD_TAG_SIZE;
        if input.len() > flow.limit as usize
            || plaintext_len > max_payload(flow.service)
            || record.packet_number() >= PACKET_NUMBER_LIMIT
            || self
                .mux
                .as_ref()
                .and_then(|mux| mux.stream(flow.stream_id))
                .and_then(|stream| stream.recv)
                .is_none_or(|recv| recv.is_closed())
        {
            return Ok(None);
        }
        let current_generation = u64::from(datagrams.receive.epoch.generation);
        let epoch = if record.generation() == current_generation {
            &mut datagrams.receive
        } else if record.generation() == current_generation + 1
            && record.generation() <= u64::from(u32::MAX)
        {
            if datagrams.next_receive.is_none() {
                datagrams.next_receive = Some(ReceiveEpoch::new(datagrams.receive.epoch.next()?));
            }
            let Some(next) = &mut datagrams.next_receive else {
                return Ok(None);
            };
            next
        } else if let Some((previous, _)) = &mut datagrams.previous
            && record.generation() == u64::from(previous.epoch.generation)
        {
            previous
        } else {
            return Ok(None);
        };
        match epoch.open(&record) {
            Ok(payload) if payload.is_empty() && !accepts_empty => Ok(None),
            Ok(payload) => {
                self.note_receive();
                Ok(Some(SessionEvent::Datagram { flow_id, payload }))
            }
            Err(SecureError::Replay | SecureError::Crypto(CryptoError::Aead)) => Ok(None),
            Err(error) => {
                self.fail_closed();
                Err(error.into())
            }
        }
    }
}

fn max_payload(service: ServiceId) -> usize {
    if service == ServiceId::UDP {
        MAX_UDP_PAYLOAD_SIZE
    } else {
        MAX_IP_DATAGRAM_PAYLOAD
    }
}

const fn record_overhead(flow_id: u64, generation: u64) -> usize {
    FIXED_RECORD_OVERHEAD + varint::encoded_len(flow_id) + varint::encoded_len(generation)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramError {
    Unavailable,
    InvalidFlowId,
    ControlStream,
    DuplicateFlow,
    FlowLimit,
    UnknownFlow,
    EmptyPayload,
    TooLarge { size: usize, limit: usize },
    KeyUpdatePending,
    KeyUpdateRequired,
}
