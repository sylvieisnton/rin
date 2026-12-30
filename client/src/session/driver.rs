// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use rin_core::service::{DeliveryMode, ServiceId};
use rin_core::{
    CarrierError, DatagramError, ErrorCode, IpDelivery, IpFlow, MuxError, ReceivedRecord, Role,
    SecureError, Session, SessionError, SessionEvent, StreamCutoffs, StreamId, Transmit, varint,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::{Instant, MissedTickBehavior};

use crate::carrier::{CLOSE_TIMEOUT, CarrierReceiver, CarrierSender, DatagramLink};
use crate::error::ClientError;

use super::datagram::{FlowKind, Outgoing, Registered};
use super::stream::{Failure, Incoming, Reservation, SendWindow, StreamReceiver, StreamSender};
use super::{RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW};

pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const PIPELINE_DEPTH: usize = 16;
const CONNECTION_CREDIT_THRESHOLD: u64 = RECEIVE_WINDOW / 4;
const STREAM_CREDIT_THRESHOLD: u64 = STREAM_RECEIVE_WINDOW / 4;
const MIN_TICK: Duration = Duration::from_millis(50);
const MAX_TICK: Duration = Duration::from_secs(1);
const FLOW_QUEUE_DEPTH: usize = 256;
const GENERATION_HEADROOM: usize = 3;

type Opened = oneshot::Sender<Result<(StreamSender, StreamReceiver), ClientError>>;

pub(super) enum Command {
    Open {
        service: ServiceId,
        reply: Opened,
    },
    Write {
        stream_id: StreamId,
        data: Vec<u8>,
        fin: bool,
        reservation: Reservation,
    },
    Reset {
        stream_id: StreamId,
        code: ErrorCode,
    },
    Stop {
        stream_id: StreamId,
        code: ErrorCode,
    },
    Consumed {
        stream_id: StreamId,
        length: u64,
    },
    Register {
        stream_id: StreamId,
        flow_id: u64,
        kind: FlowKind,
        reply: oneshot::Sender<Result<Registered, ClientError>>,
    },
    UpdateIpDatagramLimit {
        flow_id: u64,
        max_datagram_size: Option<u32>,
        reply: oneshot::Sender<Result<usize, ClientError>>,
    },
    Retire {
        flow_id: u64,
    },
    Close,
}

struct PendingWrite {
    data: Vec<u8>,
    offset: usize,
    fin: bool,
    reservation: Reservation,
}

enum Sealing {
    Ready(Vec<u8>),
    Working(JoinHandle<Result<Vec<u8>, SecureError>>),
}

impl Sealing {
    fn new(transmit: Transmit) -> Self {
        match transmit {
            Transmit::Ready(record) => Self::Ready(record),
            Transmit::Seal(job) => Self::Working(tokio::spawn(async move { job.seal() })),
        }
    }

    async fn record(&mut self) -> Result<Vec<u8>, SessionError> {
        match self {
            Self::Ready(record) => Ok(std::mem::take(record)),
            Self::Working(task) => joined(task.await),
        }
    }
}

type Opening = JoinHandle<Result<ReceivedRecord, SecureError>>;

fn joined<T>(result: Result<Result<T, SecureError>, JoinError>) -> Result<T, SessionError> {
    match result {
        Ok(result) => Ok(result?),
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

async fn next_sealed(sealing: Option<&mut Sealing>) -> Result<Vec<u8>, SessionError> {
    match sealing {
        Some(sealing) => sealing.record().await,
        None => std::future::pending().await,
    }
}

async fn next_opened(opening: Option<&mut Opening>) -> Result<ReceivedRecord, SessionError> {
    match opening {
        Some(task) => joined(task.await),
        None => std::future::pending().await,
    }
}

struct Stream {
    incoming: Option<mpsc::UnboundedSender<Incoming>>,
    prefix: Option<Vec<u8>>,
    writes: VecDeque<PendingWrite>,
    window: Arc<SendWindow>,
    sender_open: bool,
    send_closed: bool,
    stopped: Option<ErrorCode>,
    pending_reset: Option<ErrorCode>,
    pending_stop: Option<ErrorCode>,
    consumed: u64,
}

impl Stream {
    fn schedule_reset(&mut self, code: ErrorCode) {
        if !self.send_closed {
            self.send_closed = true;
            self.pending_reset = Some(code);
        }
        self.writes.clear();
    }
}

struct Ending {
    close_code: Option<ErrorCode>,
    framing_error: Option<CarrierError>,
    result: Result<(), ClientError>,
}

impl Ending {
    fn close(code: ErrorCode, result: Result<(), ClientError>) -> Self {
        Self {
            close_code: Some(code),
            framing_error: None,
            result,
        }
    }

    fn abort(error: ClientError) -> Self {
        Self {
            close_code: None,
            framing_error: match &error {
                ClientError::Carrier(framing_error) => Some(*framing_error),
                _ => None,
            },
            result: Err(error),
        }
    }

    fn failed(error: SessionError) -> Self {
        let code = match &error {
            SessionError::Secure(_) | SessionError::Crypto(_) => {
                return Self::abort(ClientError::Session(error));
            }
            SessionError::Mux(mux_error) => mux_error.code(),
            SessionError::Frame(frame_error) => frame_error.code(),
            SessionError::Record(_) => ErrorCode::ENCODING,
            _ => ErrorCode::PROTOCOL,
        };
        Self::close(code, Err(ClientError::Session(error)))
    }
}

pub(super) struct Channels {
    pub(super) commands: mpsc::UnboundedReceiver<Command>,
    pub(super) handle: mpsc::WeakUnboundedSender<Command>,
    pub(super) outgoing: mpsc::Receiver<Outgoing>,
    pub(super) datagrams: Option<DatagramLink>,
}

pub(super) struct Driver {
    session: Session,
    sender: CarrierSender,
    receiver: CarrierReceiver,
    commands: mpsc::UnboundedReceiver<Command>,
    handle: mpsc::WeakUnboundedSender<Command>,
    outgoing: mpsc::Receiver<Outgoing>,
    datagram_sender: Option<mpsc::Sender<Vec<u8>>>,
    datagram_receiver: Option<mpsc::Receiver<Vec<u8>>>,
    flows: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    streams: BTreeMap<StreamId, Stream>,
    opening: VecDeque<(ServiceId, Opened)>,
    sealing: VecDeque<Sealing>,
    sealed: Option<Vec<u8>>,
    decrypting: VecDeque<Opening>,
    receive_ended: Option<ClientError>,
    gathered: Vec<u8>,
    unsent: Option<StreamId>,
    cursor: StreamId,
    pong: Option<u64>,
    consumed: u64,
    idle_timeout: Duration,
    cover_interval_ms: u32,
    started: Instant,
    last_receive: Instant,
    last_ping: Instant,
    ping_nonce: u64,
    drain_deadline: Option<Instant>,
    drain_notice: watch::Sender<bool>,
}

impl Driver {
    pub(super) fn new(
        session: Session,
        sender: CarrierSender,
        receiver: CarrierReceiver,
        channels: Channels,
        idle_timeout: Duration,
        cover_interval_ms: u32,
    ) -> Self {
        let now = Instant::now();
        let Channels {
            commands,
            handle,
            outgoing,
            datagrams,
        } = channels;
        let (datagram_sender, datagram_receiver) =
            datagrams.map(|link| (link.sender, link.receiver)).unzip();
        Self {
            session,
            sender,
            receiver,
            commands,
            handle,
            outgoing,
            datagram_sender,
            datagram_receiver,
            flows: HashMap::new(),
            streams: BTreeMap::new(),
            opening: VecDeque::new(),
            sealing: VecDeque::new(),
            sealed: None,
            decrypting: VecDeque::new(),
            receive_ended: None,
            gathered: Vec::new(),
            unsent: None,
            cursor: StreamId::new(0),
            pong: None,
            consumed: 0,
            idle_timeout,
            cover_interval_ms,
            started: now,
            last_receive: now,
            last_ping: now,
            ping_nonce: 0,
            drain_deadline: None,
            drain_notice: watch::Sender::new(false),
        }
    }

    pub(super) fn draining(&self) -> watch::Receiver<bool> {
        self.drain_notice.subscribe()
    }

    pub(super) async fn run(mut self) -> Result<(), ClientError> {
        let ending = self.drive().await;
        self.finish(ending).await
    }

    async fn drive(&mut self) -> Ending {
        let tick_period = match self.cover_interval_ms {
            0 => MAX_TICK,
            interval => Duration::from_millis(u64::from(interval)).clamp(MIN_TICK, MAX_TICK),
        };
        let mut tick = tokio::time::interval(tick_period);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if let Err(error) = self.pump() {
                return Ending::failed(error);
            }
            let delay = self.session.next_send_delay();
            if self.drain_deadline.is_some()
                && self.streams.is_empty()
                && self.sealing.is_empty()
                && self.sealed.is_none()
                && delay.is_none()
            {
                return Ending::close(ErrorCode::NONE, Ok(()));
            }
            if self.decrypting.is_empty()
                && let Some(error) = self.receive_ended.take()
            {
                return Ending::abort(error);
            }

            let outcome = tokio::select! {
                received = self.receiver.receive(),
                    if self.receive_ended.is_none() && self.decrypting.len() < PIPELINE_DEPTH =>
                {
                    match received {
                        Ok(Some(record)) => self.receive(record).map(|()| None),
                        Ok(None) => {
                            self.receive_ended = Some(ClientError::CarrierClosed);
                            Ok(None)
                        }
                        Err(error) => {
                            self.receive_ended = Some(error);
                            Ok(None)
                        }
                    }
                }
                opened = next_opened(self.decrypting.front_mut()), if !self.decrypting.is_empty() => {
                    self.decrypting.pop_front();
                    opened.and_then(|record| self.apply(record))
                }
                record = next_sealed(self.sealing.front_mut()),
                    if self.sealed.is_none() && !self.sealing.is_empty() =>
                {
                    self.sealing.pop_front();
                    record.map(|record| {
                        self.sealed = Some(record);
                        None
                    })
                }
                permit = self.sender.reserve(), if self.sealed.is_some() => match permit {
                    Ok(permit) => {
                        if let Some(record) = self.sealed.take() {
                            permit.send(record);
                        }
                        Ok(None)
                    }
                    Err(error) => return Ending::abort(error),
                },
                command = self.commands.recv() => match command {
                    Some(Command::Close) | None => {
                        return Ending::close(ErrorCode::NONE, Ok(()));
                    }
                    Some(command) => self.command(command).map(|()| None),
                },
                Some(datagram) = self.outgoing.recv() => {
                    self.send_datagram(&datagram).map(|()| None)
                }
                record = receive_datagram(self.datagram_receiver.as_mut()) => match record {
                    Some(record) => self.receive_datagram(&record).map(|()| None),
                    None => {
                        self.datagram_receiver = None;
                        Ok(None)
                    }
                },
                () = tokio::time::sleep(delay.unwrap_or_default()),
                    if delay.is_some_and(|delay| !delay.is_zero()) => Ok(None),
                _ = tick.tick() => self.tick(),
            };
            match outcome {
                Ok(None) => {}
                Ok(Some(ending)) => return ending,
                Err(error) => return Ending::failed(error),
            }
        }
    }

    async fn finish(self, ending: Ending) -> Result<(), ClientError> {
        let Self {
            mut session,
            sender,
            mut receiver,
            sealing,
            sealed,
            ..
        } = self;
        let mut result = ending.result;
        if let Some(code) = ending.close_code
            && session.is_established()
        {
            let flushed = tokio::time::timeout(CLOSE_TIMEOUT, async {
                if let Some(record) = sealed {
                    sender.send(record).await?;
                }
                for mut pending in sealing {
                    sender.send(pending.record().await?).await?;
                }
                session.close(code, &[])?;
                while let Some(record) = session.poll_transmit()? {
                    sender.send(record).await?;
                }
                Ok(())
            })
            .await
            .unwrap_or(Err(ClientError::CarrierTimeout));
            result = result.and(flushed);
        }
        let closed = sender.close(ending.framing_error).await;
        receiver.drain().await;
        match result {
            Err(ClientError::CarrierClosed) => closed.and(Err(ClientError::CarrierClosed)),
            result => result,
        }
    }

    fn receive(&mut self, record: Vec<u8>) -> Result<(), SessionError> {
        let job = self.session.prepare_receive(record)?;
        self.decrypting
            .push_back(tokio::spawn(async move { job.open() }));
        Ok(())
    }

    fn apply(&mut self, record: ReceivedRecord) -> Result<Option<Ending>, SessionError> {
        let events = self.session.receive_opened(record)?;
        self.last_receive = Instant::now();
        for event in events {
            if let Some(ending) = self.event(event)? {
                return Ok(Some(ending));
            }
        }
        Ok(None)
    }

    fn event(&mut self, event: SessionEvent) -> Result<Option<Ending>, SessionError> {
        match event {
            SessionEvent::StreamData {
                stream_id,
                fin,
                payload,
                ..
            } => {
                let length = payload.len() as u64;
                let incoming = self
                    .streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.incoming.as_ref());
                let delivered = incoming.is_some_and(|incoming| {
                    payload.is_empty() || incoming.send(Incoming::Data(payload)).is_ok()
                });
                if !delivered {
                    self.return_connection_credit(length)?;
                }
                if fin
                    && let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(incoming) = stream.incoming.take()
                {
                    let _ = incoming.send(Incoming::Finished);
                    self.settle(stream_id)?;
                }
            }
            SessionEvent::StreamReset {
                stream_id,
                code,
                unreceived,
            } => {
                if unreceived != 0 {
                    self.return_connection_credit(unreceived)?;
                }
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && let Some(incoming) = stream.incoming.take()
                {
                    let _ = incoming.send(Incoming::Reset(code));
                    self.settle(stream_id)?;
                }
            }
            SessionEvent::DataBlocked { .. } => {
                if self.consumed != 0 {
                    let increment = std::mem::take(&mut self.consumed);
                    self.session.grant_data(increment)?;
                }
            }
            SessionEvent::StreamDataBlocked { stream_id, .. } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && stream.incoming.is_some()
                    && stream.consumed != 0
                {
                    let increment = std::mem::take(&mut stream.consumed);
                    self.session.grant_stream_data(stream_id, increment)?;
                }
            }
            SessionEvent::StopSending { stream_id, code } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.sender_open = false;
                    stream.stopped = Some(code);
                    stream.window.fail(Failure::Reset(code));
                    stream.schedule_reset(code);
                    self.settle(stream_id)?;
                } else {
                    match self.session.reset_stream(stream_id, code) {
                        Ok(()) | Err(SessionError::Mux(MuxError::StreamState { .. })) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            SessionEvent::Ping { nonce, ack: false } => self.pong = Some(nonce),
            SessionEvent::GoAway { cutoffs, .. } => self.drain(cutoffs),
            SessionEvent::ConnectionClose { code, .. } => {
                return Ok(Some(Ending {
                    close_code: None,
                    framing_error: None,
                    result: if code == ErrorCode::NONE {
                        Ok(())
                    } else {
                        Err(ClientError::ClosedByPeer { code })
                    },
                }));
            }
            _ => {}
        }
        Ok(None)
    }

    fn command(&mut self, command: Command) -> Result<(), SessionError> {
        match command {
            Command::Open { service, reply } => self.opening.push_back((service, reply)),
            Command::Write {
                stream_id,
                data,
                fin,
                reservation,
            } => self.write(stream_id, data, fin, reservation),
            Command::Reset { stream_id, code } => {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.sender_open = false;
                    stream.schedule_reset(code);
                    self.settle(stream_id)?;
                }
            }
            Command::Stop { stream_id, code } => {
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && stream.incoming.take().is_some()
                {
                    stream.pending_stop = Some(code);
                    self.settle(stream_id)?;
                }
            }
            Command::Consumed { stream_id, length } => {
                self.return_connection_credit(length)?;
                if let Some(stream) = self.streams.get_mut(&stream_id)
                    && stream.incoming.is_some()
                {
                    stream.consumed += length;
                    if stream.consumed >= STREAM_CREDIT_THRESHOLD {
                        let increment = std::mem::take(&mut stream.consumed);
                        self.session.grant_stream_data(stream_id, increment)?;
                    }
                }
            }
            Command::Register {
                stream_id,
                flow_id,
                kind,
                reply,
            } => {
                let registered = self.register(stream_id, flow_id, kind);
                let ok = registered.is_ok();
                if reply.send(registered).is_err() && ok {
                    self.retire(flow_id);
                }
            }
            Command::UpdateIpDatagramLimit {
                flow_id,
                max_datagram_size,
                reply,
            } => {
                let updated = self.update_ip_datagram_limit(flow_id, max_datagram_size);
                let _ = reply.send(updated);
            }
            Command::Retire { flow_id } => self.retire(flow_id),
            Command::Close => {}
        }
        Ok(())
    }

    fn register(
        &mut self,
        stream_id: StreamId,
        flow_id: u64,
        kind: FlowKind,
    ) -> Result<Registered, ClientError> {
        match kind {
            FlowKind::Udp => self.session.register_udp_datagram_flow(
                stream_id,
                flow_id,
                DeliveryMode::Auto,
                None,
            )?,
            FlowKind::Ip { max_datagram_size } => self.session.register_ip_datagram_flow(
                stream_id,
                IpFlow {
                    flow_id,
                    lease: "",
                    delivery: IpDelivery::Datagram,
                },
                max_datagram_size,
            )?,
        }
        let Some(payload_limit) = self
            .session
            .datagram_payload_limit(flow_id)
            .and_then(|limit| limit.checked_sub(GENERATION_HEADROOM))
            .filter(|limit| *limit > 0)
        else {
            self.session.retire_datagram_flow(flow_id);
            return Err(ClientError::DatagramTunnelUnavailable);
        };
        let (sender, incoming) = mpsc::channel(FLOW_QUEUE_DEPTH);
        self.flows.insert(flow_id, sender);
        Ok(Registered {
            payload_limit,
            incoming,
        })
    }

    fn update_ip_datagram_limit(
        &mut self,
        flow_id: u64,
        max_datagram_size: Option<u32>,
    ) -> Result<usize, ClientError> {
        self.session
            .update_ip_datagram_limit(flow_id, max_datagram_size)?;
        self.session
            .datagram_payload_limit(flow_id)
            .and_then(|limit| limit.checked_sub(GENERATION_HEADROOM))
            .filter(|limit| *limit > 0)
            .ok_or(ClientError::DatagramTunnelUnavailable)
    }

    fn retire(&mut self, flow_id: u64) {
        self.flows.remove(&flow_id);
        self.session.retire_datagram_flow(flow_id);
    }

    fn send_datagram(&mut self, datagram: &Outgoing) -> Result<(), SessionError> {
        let Some(sender) = &self.datagram_sender else {
            return Ok(());
        };
        match self
            .session
            .send_datagram(datagram.flow_id, &datagram.payload)
        {
            Ok(record) => {
                let _ = sender.try_send(record);
                Ok(())
            }
            Err(SessionError::Datagram(DatagramError::KeyUpdateRequired)) => {
                self.session.key_update().map(drop)
            }
            Err(SessionError::Datagram(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn receive_datagram(&mut self, record: &[u8]) -> Result<(), SessionError> {
        if let Some(SessionEvent::Datagram { flow_id, payload }) =
            self.session.receive_datagram(record)?
        {
            self.last_receive = Instant::now();
            if let Some(flow) = self.flows.get(&flow_id) {
                let _ = flow.try_send(payload);
            }
        }
        Ok(())
    }

    fn write(&mut self, stream_id: StreamId, data: Vec<u8>, fin: bool, reservation: Reservation) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            reservation.fail(if self.drain_deadline.is_some() {
                Failure::Draining
            } else {
                Failure::Closed
            });
            return;
        };
        if fin {
            stream.sender_open = false;
        }
        if let Some(code) = stream.stopped {
            reservation.fail(Failure::Reset(code));
            return;
        }
        stream.writes.push_back(PendingWrite {
            data,
            offset: 0,
            fin,
            reservation,
        });
    }

    fn pump(&mut self) -> Result<(), SessionError> {
        if !self.session.is_established() {
            return Ok(());
        }
        loop {
            match self.session.next_send_delay() {
                None => {
                    if let Some(nonce) = self.pong.take() {
                        self.session.pong(nonce)?;
                        continue;
                    }
                    self.open_streams()?;
                    if !self.admit()? {
                        break;
                    }
                }
                Some(delay) if delay.is_zero() && self.sealing.len() < PIPELINE_DEPTH => {
                    let Some(transmit) = self.session.poll_transmit_job()? else {
                        break;
                    };
                    self.sealing.push_back(Sealing::new(transmit));
                }
                Some(_) => break,
            }
        }
        Ok(())
    }

    fn open_streams(&mut self) -> Result<(), SessionError> {
        while self.unsent.is_none() {
            let Some((service, reply)) = self.opening.pop_front() else {
                break;
            };
            let Some(commands) = self.handle.upgrade() else {
                break;
            };
            if reply.is_closed() {
                continue;
            }
            if self.drain_deadline.is_some() {
                let _ = reply.send(Err(ClientError::Draining));
                continue;
            }
            let mut prefix = Vec::new();
            varint::encode_into(service.to_u64(), &mut prefix)?;
            let stream_id = match self.session.open_bidi() {
                Ok(stream_id) => stream_id,
                Err(SessionError::Mux(MuxError::StreamLimit { .. })) => {
                    let _ = reply.send(Err(ClientError::StreamLimit));
                    continue;
                }
                Err(SessionError::Mux(MuxError::Draining { .. })) => {
                    let _ = reply.send(Err(ClientError::Draining));
                    continue;
                }
                Err(error) => return Err(error),
            };
            let (incoming, received) = mpsc::unbounded_channel();
            let window = SendWindow::new();
            self.streams.insert(
                stream_id,
                Stream {
                    incoming: Some(incoming),
                    prefix: Some(prefix),
                    writes: VecDeque::new(),
                    window: Arc::clone(&window),
                    sender_open: true,
                    send_closed: false,
                    stopped: None,
                    pending_reset: None,
                    pending_stop: None,
                    consumed: 0,
                },
            );
            self.unsent = Some(stream_id);
            let _ = reply.send(Ok((
                StreamSender::new(stream_id, commands.clone(), window),
                StreamReceiver::new(stream_id, commands, received),
            )));
        }
        Ok(())
    }

    fn admit(&mut self) -> Result<bool, SessionError> {
        let after = (Bound::Excluded(self.cursor), Bound::Unbounded);
        let ready: Vec<StreamId> = self
            .streams
            .range(after)
            .chain(self.streams.range(..=self.cursor))
            .filter(|(_, stream)| stream.prefix.is_some() || !stream.writes.is_empty())
            .map(|(stream_id, _)| *stream_id)
            .collect();
        for stream_id in ready {
            if self.advance(stream_id)? {
                self.cursor = stream_id;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn advance(&mut self, stream_id: StreamId) -> Result<bool, SessionError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(false);
        };
        let capacity =
            usize::try_from(self.session.send_capacity(stream_id)?).unwrap_or(usize::MAX);
        if let Some(prefix) = &stream.prefix {
            if capacity < prefix.len() {
                return Ok(false);
            }
            self.session.send_data(stream_id, prefix, false)?;
            stream.prefix = None;
            self.unsent = None;
        } else {
            let limit = capacity.min(self.session.data_payload_limit(stream_id));
            let queued = stream.writes.len();
            let Some(write) = stream.writes.front_mut() else {
                return Ok(false);
            };
            let remaining = write.data.len() - write.offset;
            if limit == 0 && remaining != 0 {
                return Ok(false);
            }
            if remaining >= limit || queued == 1 {
                let length = remaining.min(limit);
                let last = length == remaining;
                let end = write.offset + length;
                let fin = write.fin && last;
                self.session
                    .send_data(stream_id, &write.data[write.offset..end], fin)?;
                if fin {
                    stream.send_closed = true;
                }
                write.offset = end;
                if last && let Some(write) = stream.writes.pop_front() {
                    write.reservation.release();
                }
            } else {
                let fin = gather(&mut stream.writes, &mut self.gathered, limit);
                self.session.send_data(stream_id, &self.gathered, fin)?;
                if fin {
                    stream.send_closed = true;
                }
            }
        }
        self.settle(stream_id)?;
        Ok(true)
    }

    fn settle(&mut self, stream_id: StreamId) -> Result<(), SessionError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if stream.prefix.is_some() {
            return Ok(());
        }
        if let Some(code) = stream.pending_reset.take() {
            self.session.reset_stream(stream_id, code)?;
        }
        if let Some(code) = stream.pending_stop.take() {
            self.session.stop_sending(stream_id, code)?;
        }
        if !stream.sender_open && stream.incoming.is_none() && stream.writes.is_empty() {
            self.streams.remove(&stream_id);
        }
        Ok(())
    }

    fn drain(&mut self, cutoffs: StreamCutoffs) {
        self.drain_notice.send_replace(true);
        self.drain_deadline
            .get_or_insert_with(|| Instant::now() + DRAIN_TIMEOUT);
        for (_, reply) in self.opening.drain(..) {
            let _ = reply.send(Err(ClientError::Draining));
        }
        let refused: Vec<StreamId> = self
            .streams
            .keys()
            .copied()
            .filter(|id| {
                id.initiator() == Role::Client && !cutoffs.accepts(id.direction(), id.index())
            })
            .collect();
        for stream_id in refused {
            let Some(stream) = self.streams.remove(&stream_id) else {
                continue;
            };
            if let Some(incoming) = stream.incoming {
                let _ = incoming.send(Incoming::Reset(ErrorCode::SHUTTING_DOWN));
            }
            stream.window.fail(Failure::Draining);
            if stream.prefix.is_some() {
                self.unsent = None;
            }
        }
    }

    fn return_connection_credit(&mut self, length: u64) -> Result<(), SessionError> {
        self.consumed += length;
        if self.consumed >= CONNECTION_CREDIT_THRESHOLD {
            let increment = std::mem::take(&mut self.consumed);
            self.session.grant_data(increment)?;
        }
        Ok(())
    }

    fn tick(&mut self) -> Result<Option<Ending>, SessionError> {
        let now = Instant::now();
        if self.drain_deadline.is_some_and(|deadline| now >= deadline) {
            return Ok(Some(Ending::close(ErrorCode::NONE, Ok(()))));
        }
        let silence = now - self.last_receive;
        if silence >= self.idle_timeout {
            return Ok(Some(Ending::close(
                ErrorCode::IDLE_TIMEOUT,
                Err(ClientError::IdleTimeout),
            )));
        }
        let ping_after = self.idle_timeout / 3;
        if silence >= ping_after && now - self.last_ping >= ping_after {
            self.last_ping = now;
            self.ping_nonce = self.ping_nonce.wrapping_add(1);
            self.session.ping(self.ping_nonce)?;
        }
        if self.cover_interval_ms != 0 {
            let elapsed = u64::try_from((now - self.started).as_millis()).unwrap_or(u64::MAX);
            let idle = self.streams.values().all(|stream| stream.writes.is_empty());
            self.session.cover_traffic(elapsed, idle)?;
        }
        Ok(None)
    }
}

fn gather(writes: &mut VecDeque<PendingWrite>, gathered: &mut Vec<u8>, limit: usize) -> bool {
    gathered.clear();
    let mut fin = false;
    while gathered.len() < limit {
        let Some(write) = writes.front_mut() else {
            break;
        };
        let end = write.data.len().min(write.offset + limit - gathered.len());
        gathered.extend_from_slice(&write.data[write.offset..end]);
        write.offset = end;
        if end < write.data.len() {
            break;
        }
        fin = write.fin;
        if let Some(write) = writes.pop_front() {
            write.reservation.release();
        }
    }
    fin
}

async fn receive_datagram(receiver: Option<&mut mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}
