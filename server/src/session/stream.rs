// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use rin_core::{
    Direction, ErrorCode, MuxError, Response, ResponseStatus, Session, SessionError, StreamId,
};

use super::RECEIVE_WINDOW;

const CREDIT_THRESHOLD: u64 = RECEIVE_WINDOW / 4;

struct Stream {
    response: Option<Vec<u8>>,
    peer_finished: bool,
}

#[derive(Default)]
pub(super) struct Streams {
    open: BTreeMap<StreamId, Stream>,
    consumed: u64,
}

impl Streams {
    pub(super) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    pub(super) fn data(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        length: usize,
        fin: bool,
    ) -> Result<(), SessionError> {
        self.consumed += length as u64;
        if self.consumed >= CREDIT_THRESHOLD {
            session.grant_data(std::mem::take(&mut self.consumed))?;
        }
        if let Some(stream) = self.track(session, stream_id)? {
            stream.peer_finished |= fin;
        }
        Ok(())
    }

    pub(super) fn reset(
        &mut self,
        session: &Session,
        stream_id: StreamId,
    ) -> Result<(), SessionError> {
        if let Some(stream) = self.track(session, stream_id)? {
            stream.peer_finished = true;
        }
        Ok(())
    }

    pub(super) fn stop(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        if let Some(stream) = self.track(session, stream_id)? {
            stream.response = None;
        }
        match session.reset_stream(stream_id, code) {
            Ok(()) | Err(SessionError::Mux(MuxError::StreamState { .. })) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) fn pump(&mut self, session: &mut Session) -> Result<(), SessionError> {
        if self.open.is_empty() {
            return Ok(());
        }
        for (&stream_id, stream) in &mut self.open {
            let Some(response) = &stream.response else {
                continue;
            };
            if session.send_capacity(stream_id)? < response.len() as u64 {
                continue;
            }
            session.send_data(stream_id, response, true)?;
            stream.response = None;
            if !stream.peer_finished {
                session.stop_sending(stream_id, ErrorCode::UNSUPPORTED)?;
            }
        }

        let mut closed = 0;
        self.open.retain(|&stream_id, stream| {
            let retired = stream.response.is_none() && session.is_stream_closed(stream_id);
            closed += u64::from(retired);
            !retired
        });
        if closed != 0 {
            session.grant_streams(Direction::Bidirectional, closed)?;
        }
        Ok(())
    }

    fn track(
        &mut self,
        session: &Session,
        stream_id: StreamId,
    ) -> Result<Option<&mut Stream>, SessionError> {
        let vacant = match self.open.entry(stream_id) {
            Entry::Occupied(entry) => return Ok(Some(entry.into_mut())),
            Entry::Vacant(entry) => entry,
        };
        if session.is_stream_closed(stream_id) {
            return Ok(None);
        }
        let mut response = Vec::new();
        Response {
            status: ResponseStatus::Error,
            code: ErrorCode::UNSUPPORTED,
            detail: "",
            payload: &[],
        }
        .encode(&mut response)?;
        Ok(Some(vacant.insert(Stream {
            response: Some(response),
            peer_finished: false,
        })))
    }
}
