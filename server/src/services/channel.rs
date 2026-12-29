// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rin_core::{ErrorCode, StreamId};
use tokio::sync::mpsc;

pub(crate) enum Input {
    Data(Vec<u8>),
    Finish,
}

pub(crate) enum Event {
    Data(Vec<u8>),
    Consumed(usize),
    Finish,
    Reject(ErrorCode),
    Abort(ErrorCode),
    Done,
}

pub(crate) type Events = mpsc::UnboundedSender<(StreamId, Event)>;

pub(crate) struct Inbound {
    stream_id: StreamId,
    input: mpsc::UnboundedReceiver<Input>,
    events: Events,
}

impl Inbound {
    pub(crate) const fn new(
        stream_id: StreamId,
        input: mpsc::UnboundedReceiver<Input>,
        events: Events,
    ) -> Self {
        Self {
            stream_id,
            input,
            events,
        }
    }

    pub(crate) async fn receive(&mut self) -> Option<Input> {
        self.input.recv().await
    }

    pub(crate) fn consumed(&self, length: usize) {
        let _ = self.events.send((self.stream_id, Event::Consumed(length)));
    }
}

pub(crate) struct Outbound {
    stream_id: StreamId,
    acks: mpsc::Receiver<()>,
    events: Events,
}

impl Outbound {
    pub(crate) const fn new(stream_id: StreamId, acks: mpsc::Receiver<()>, events: Events) -> Self {
        Self {
            stream_id,
            acks,
            events,
        }
    }

    pub(crate) async fn send(&mut self, data: Vec<u8>) -> bool {
        self.emit(Event::Data(data));
        self.acks.recv().await.is_some()
    }

    pub(crate) async fn stopped(&mut self) {
        while self.acks.recv().await.is_some() {}
    }

    pub(crate) fn finish(&self) {
        self.emit(Event::Finish);
    }

    pub(crate) fn reject(&self, code: ErrorCode) {
        self.emit(Event::Reject(code));
    }

    pub(crate) fn abort(&self, code: ErrorCode) {
        self.emit(Event::Abort(code));
    }

    pub(crate) fn done(&self) {
        self.emit(Event::Done);
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send((self.stream_id, event));
    }
}
