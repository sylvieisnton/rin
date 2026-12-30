// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::future;
use std::ops::Bound;
use std::sync::Arc;

use rin_core::service::MAX_EARLY_DATA_SIZE;
use rin_core::{ErrorCode, MuxError, ResponseStatus, Session, SessionError, StreamId};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

use crate::services::{
    self, Call, Context, Datagram, Event, Events, Inbound, Input, Outbound, Parsed,
};

use super::datagram::Flows;
use super::{RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW};

const CREDIT_THRESHOLD: u64 = RECEIVE_WINDOW / 4;
const STREAM_CREDIT_THRESHOLD: u64 = STREAM_RECEIVE_WINDOW / 4;
const MAX_SERVICE_STREAMS: usize = 200;

struct Task {
    input: Option<mpsc::UnboundedSender<Input>>,
    acks: Option<mpsc::Sender<()>>,
    abort: AbortHandle,
    in_flight: usize,
}

enum Receiving {
    Request(Vec<u8>),
    Service(Task),
    Discard,
}

struct Stream {
    receiving: Receiving,
    pending: Vec<u8>,
    peer_finished: bool,
    opened: bool,
    early: usize,
    credit: u64,
    send: Vec<u8>,
    sent: usize,
    finish: bool,
    muted: bool,
    stop: Option<ErrorCode>,
    stopped: bool,
}

impl Stream {
    fn new() -> Self {
        Self {
            receiving: Receiving::Request(Vec::new()),
            pending: Vec::new(),
            peer_finished: false,
            opened: false,
            early: 0,
            credit: 0,
            send: Vec::new(),
            sent: 0,
            finish: false,
            muted: false,
            stop: None,
            stopped: false,
        }
    }

    fn forward(&mut self) {
        let Receiving::Service(task) = &mut self.receiving else {
            return;
        };
        if task.in_flight != 0 {
            return;
        }
        let Some(input) = &task.input else {
            return;
        };
        if !self.pending.is_empty() {
            task.in_flight = self.pending.len();
            let _ = input.send(Input::Data(std::mem::take(&mut self.pending)));
        } else if self.peer_finished {
            let _ = input.send(Input::Finish);
            task.input = None;
        }
    }

    fn discard(&mut self) -> usize {
        let mut unused = std::mem::take(&mut self.pending).len();
        match std::mem::replace(&mut self.receiving, Receiving::Discard) {
            Receiving::Request(request) => unused += request.len(),
            Receiving::Service(task) => {
                unused += task.in_flight;
                task.abort.abort();
            }
            Receiving::Discard => {}
        }
        unused
    }

    fn respond(&mut self, data: Vec<u8>) {
        if !self.muted {
            self.send = data;
            self.sent = 0;
        }
    }

    fn mute(&mut self) {
        self.muted = true;
        self.send = Vec::new();
        self.sent = 0;
        self.finish = false;
    }

    fn stop_peer(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        if !self.peer_finished && !self.stopped {
            self.stopped = true;
            session.stop_sending(stream_id, code)?;
        }
        Ok(())
    }

    fn sendable(&self, session: &Session, stream_id: StreamId) -> bool {
        if self.muted {
            return false;
        }
        if self.sent < self.send.len() {
            return session
                .send_capacity(stream_id)
                .is_ok_and(|capacity| capacity != 0);
        }
        self.finish
    }
}

pub(super) struct Streams {
    context: Arc<Context>,
    open: BTreeMap<StreamId, Stream>,
    tasks: JoinSet<()>,
    events: mpsc::UnboundedReceiver<(StreamId, Event)>,
    event_sender: Events,
    cursor: Option<StreamId>,
    consumed: u64,
    next_flow_id: u64,
    datagrams: Flows,
}

impl Streams {
    pub(super) fn new(context: Context, datagrams: Option<mpsc::Sender<Datagram>>) -> Self {
        let (event_sender, events) = mpsc::unbounded_channel();
        Self {
            context: Arc::new(context),
            open: BTreeMap::new(),
            tasks: JoinSet::new(),
            events,
            event_sender,
            cursor: None,
            consumed: 0,
            next_flow_id: 0,
            datagrams: Flows::new(datagrams),
        }
    }

    pub(super) fn datagram(&self, flow_id: u64, payload: Vec<u8>) {
        self.datagrams.deliver(flow_id, payload);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    pub(super) async fn event(&mut self) -> (StreamId, Event) {
        match self.events.recv().await {
            Some(event) => event,
            None => future::pending().await,
        }
    }

    pub(super) fn data(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        payload: Vec<u8>,
        fin: bool,
    ) -> Result<(), SessionError> {
        let length = payload.len();
        let Some(stream) = self.track(session, stream_id) else {
            return self.release(session, length as u64);
        };
        stream.peer_finished |= fin;
        match &mut stream.receiving {
            Receiving::Request(request) => {
                request.extend_from_slice(&payload);
                self.dispatch(session, stream_id)
            }
            Receiving::Service(_) => {
                stream.pending.extend_from_slice(&payload);
                if !stream.opened {
                    stream.early += length;
                    if stream.early > MAX_EARLY_DATA_SIZE {
                        return self.reject(session, stream_id, ErrorCode::INVALID_REQUEST);
                    }
                }
                stream.forward();
                Ok(())
            }
            Receiving::Discard => {
                if length != 0 {
                    if stream.finish {
                        stream.stop.get_or_insert(ErrorCode::INVALID_REQUEST);
                    } else {
                        stream.stop_peer(session, stream_id, ErrorCode::INVALID_REQUEST)?;
                    }
                }
                self.release(session, length as u64)
            }
        }
    }

    pub(super) fn reset(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        unreceived: u64,
    ) -> Result<(), SessionError> {
        let Some(stream) = self.track(session, stream_id) else {
            return self.release(session, unreceived);
        };
        stream.peer_finished = true;
        let send_open = !stream.muted;
        stream.mute();
        let unused = stream.discard();
        if send_open {
            reset_stream(session, stream_id, ErrorCode::NONE)?;
        }
        self.release(session, (unused as u64).saturating_add(unreceived))
    }

    pub(super) fn stop(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        let Some(stream) = self.track(session, stream_id) else {
            return Ok(());
        };
        let send_open = !stream.muted;
        stream.mute();
        if let Receiving::Service(task) = &mut stream.receiving {
            task.acks = None;
        }
        if send_open {
            reset_stream(session, stream_id, code)?;
        }
        Ok(())
    }

    pub(super) fn flush_data_credit(&mut self, session: &mut Session) -> Result<(), SessionError> {
        if self.consumed != 0 {
            session.grant_data(std::mem::take(&mut self.consumed))?;
        }
        Ok(())
    }

    pub(super) fn flush_stream_credit(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
    ) -> Result<(), SessionError> {
        let Some(stream) = self.open.get_mut(&stream_id) else {
            return Ok(());
        };
        if stream.credit != 0 && !stream.peer_finished {
            session.grant_stream_data(stream_id, std::mem::take(&mut stream.credit))?;
        }
        Ok(())
    }

    pub(super) fn handle(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        event: Event,
    ) -> Result<(), SessionError> {
        let Some(stream) = self.open.get_mut(&stream_id) else {
            return Ok(());
        };
        let Receiving::Service(task) = &mut stream.receiving else {
            return Ok(());
        };
        match event {
            Event::Data(data) => {
                stream.opened = true;
                stream.respond(data);
            }
            Event::Consumed(length) => {
                task.in_flight = task.in_flight.saturating_sub(length);
                stream.forward();
                stream.credit += length as u64;
                if stream.credit >= STREAM_CREDIT_THRESHOLD && !stream.peer_finished {
                    session.grant_stream_data(stream_id, std::mem::take(&mut stream.credit))?;
                }
                return self.release(session, length as u64);
            }
            Event::Finish => stream.finish = !stream.muted,
            Event::Reject(code) => return self.reject(session, stream_id, code),
            Event::Abort(code) => {
                let send_open = !stream.muted;
                stream.mute();
                let unused = stream.discard();
                if send_open {
                    reset_stream(session, stream_id, code)?;
                }
                stream.stop_peer(session, stream_id, code)?;
                return self.release(session, unused as u64);
            }
            Event::Done => {
                let unused = stream.discard();
                return self.release(session, unused as u64);
            }
            Event::Register {
                flow_id,
                kind,
                reply,
            } => {
                let registered = self.datagrams.register(session, stream_id, flow_id, kind);
                if let Some(flow) = registered {
                    let _ = reply.send(flow);
                }
            }
        }
        Ok(())
    }

    pub(super) fn pump(&mut self, session: &mut Session) {
        while self.tasks.try_join_next().is_some() {}
        self.datagrams.retire_closed(session);
        self.open.retain(|&stream_id, stream| {
            matches!(stream.receiving, Receiving::Service(_))
                || !session.is_stream_closed(stream_id)
        });
    }

    pub(super) fn send_chunk(&mut self, session: &mut Session) -> Result<(), SessionError> {
        let after = match self.cursor {
            Some(cursor) => (Bound::Excluded(cursor), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let next = self
            .open
            .range(after)
            .chain(self.open.iter())
            .find(|&(&stream_id, stream)| stream.sendable(session, stream_id))
            .map(|(&stream_id, _)| stream_id);
        let Some(stream_id) = next else {
            return Ok(());
        };
        let Some(stream) = self.open.get_mut(&stream_id) else {
            return Ok(());
        };
        self.cursor = Some(stream_id);

        let remaining = &stream.send[stream.sent..];
        let capacity = usize::try_from(session.send_capacity(stream_id)?).unwrap_or(usize::MAX);
        let take = remaining
            .len()
            .min(capacity)
            .min(session.data_payload_limit(stream_id));
        let drained = take == remaining.len();
        let fin = drained && stream.finish;
        session.send_data(stream_id, &remaining[..take], fin)?;
        stream.sent += take;
        if !drained {
            return Ok(());
        }

        stream.send = Vec::new();
        stream.sent = 0;
        if fin {
            stream.finish = false;
            stream.muted = true;
            if let Some(code) = stream.stop.take() {
                stream.stop_peer(session, stream_id, code)?;
            }
        }
        if let Receiving::Service(task) = &stream.receiving
            && let Some(acks) = &task.acks
            && take != 0
        {
            let _ = acks.try_send(());
        }
        Ok(())
    }

    fn dispatch(&mut self, session: &mut Session, stream_id: StreamId) -> Result<(), SessionError> {
        let running = self
            .open
            .values()
            .filter(|stream| matches!(stream.receiving, Receiving::Service(_)))
            .count();
        let Some(stream) = self.open.get_mut(&stream_id) else {
            return Ok(());
        };
        let Receiving::Request(request) = &mut stream.receiving else {
            return Ok(());
        };
        let (call, length) = match services::parse(&self.context, request, stream.peer_finished) {
            Parsed::Incomplete => return Ok(()),
            Parsed::Invalid(code) => return self.reject(session, stream_id, code),
            Parsed::Complete { call, length } => (call, length),
        };
        if running >= MAX_SERVICE_STREAMS && !matches!(call, Call::Capabilities) {
            return self.reject(session, stream_id, ErrorCode::RESOURCE_LIMIT);
        }
        let rest = request.split_off(length);
        stream.credit += length as u64;

        if matches!(call, Call::Capabilities) {
            stream.receiving = Receiving::Discard;
            let response = services::response(
                ResponseStatus::Ok,
                ErrorCode::NONE,
                &self.context.capabilities,
            )?;
            stream.respond(response);
            stream.finish = !stream.muted;
            return self.release(session, length as u64);
        }

        let (input_sender, input) = mpsc::unbounded_channel();
        let (ack_sender, acks) = mpsc::channel(1);
        let flow_id = self.next_flow_id;
        self.next_flow_id += 1;
        let abort = self.tasks.spawn(services::serve(
            Arc::clone(&self.context),
            call,
            flow_id,
            Inbound::new(stream_id, input, self.event_sender.clone()),
            Outbound::new(stream_id, acks, self.event_sender.clone()),
        ));
        stream.receiving = Receiving::Service(Task {
            input: Some(input_sender),
            acks: (!stream.muted).then_some(ack_sender),
            abort,
            in_flight: 0,
        });
        stream.early = rest.len();
        stream.pending = rest;
        stream.forward();
        self.release(session, length as u64)
    }

    fn reject(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        let Some(stream) = self.open.get_mut(&stream_id) else {
            return Ok(());
        };
        let unused = stream.discard();
        let response = services::response(ResponseStatus::Error, code, &[])?;
        stream.respond(response);
        if stream.muted {
            stream.stop_peer(session, stream_id, code)?;
        } else {
            stream.finish = true;
            stream.stop = Some(code);
        }
        self.release(session, unused as u64)
    }

    fn release(&mut self, session: &mut Session, length: u64) -> Result<(), SessionError> {
        self.consumed += length;
        if self.consumed >= CREDIT_THRESHOLD {
            session.grant_data(std::mem::take(&mut self.consumed))?;
        }
        Ok(())
    }

    fn track(&mut self, session: &Session, stream_id: StreamId) -> Option<&mut Stream> {
        match self.open.entry(stream_id) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) => {
                (!session.is_stream_closed(stream_id)).then(|| entry.insert(Stream::new()))
            }
        }
    }
}

fn reset_stream(
    session: &mut Session,
    stream_id: StreamId,
    code: ErrorCode,
) -> Result<(), SessionError> {
    match session.reset_stream(stream_id, code) {
        Ok(()) | Err(SessionError::Mux(MuxError::StreamState { .. })) => Ok(()),
        Err(error) => Err(error),
    }
}
