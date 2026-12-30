use std::collections::BTreeMap;

mod event;
mod stream;

use crate::error::ErrorCode;
use crate::frame::{Direction, Frame, StreamCutoffs, Urgency};

pub use self::event::{MuxError, MuxEvent};
pub use self::stream::{Priority, RecvState, Role, SendState, StreamId, StreamState};
use self::stream::{kind_index, stream_kind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxLimits {
    pub max_streams_bidi: u64,
    pub max_streams_uni: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data: u64,
}

impl MuxLimits {
    pub const fn new(
        max_streams_bidi: u64,
        max_streams_uni: u64,
        initial_max_data: u64,
        initial_max_stream_data: u64,
    ) -> Self {
        Self {
            max_streams_bidi,
            max_streams_uni,
            initial_max_data,
            initial_max_stream_data,
        }
    }
}

#[derive(Debug)]
pub struct Mux {
    role: Role,
    local: MuxLimits,
    peer: MuxLimits,
    send_max_data: u64,
    send_data_used: u64,
    recv_max_data: u64,
    recv_data_used: u64,
    send_max_streams_bidi: u64,
    send_max_streams_uni: u64,
    recv_max_streams_bidi: u64,
    recv_max_streams_uni: u64,
    next_local_bidi: u64,
    next_local_uni: u64,
    next_peer_bidi: u64,
    next_peer_uni: u64,
    open_counts: [u64; 4],
    streams: BTreeMap<u64, StreamState>,
    goaway: Option<StreamCutoffs>,
    sent_goaway: Option<StreamCutoffs>,
    closed: bool,
}

impl Mux {
    pub fn new(role: Role, local: MuxLimits, peer: MuxLimits) -> Self {
        Self {
            role,
            local,
            peer,
            send_max_data: peer.initial_max_data,
            send_data_used: 0,
            recv_max_data: local.initial_max_data,
            recv_data_used: 0,
            send_max_streams_bidi: peer.max_streams_bidi,
            send_max_streams_uni: peer.max_streams_uni,
            recv_max_streams_bidi: local.max_streams_bidi,
            recv_max_streams_uni: local.max_streams_uni,
            next_local_bidi: 0,
            next_local_uni: 0,
            next_peer_bidi: 0,
            next_peer_uni: 0,
            open_counts: [0; 4],
            streams: BTreeMap::new(),
            goaway: None,
            sent_goaway: None,
            closed: false,
        }
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    pub const fn goaway(&self) -> Option<StreamCutoffs> {
        self.goaway
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn peer_cutoffs(&self) -> StreamCutoffs {
        self.sent_goaway.unwrap_or(StreamCutoffs {
            bidirectional: self.next_peer_bidi,
            unidirectional: self.next_peer_uni,
        })
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn start_drain(&mut self) {
        self.sent_goaway = Some(self.peer_cutoffs());
    }

    pub fn open_bidi(&mut self) -> Result<StreamId, MuxError> {
        self.open_stream(Direction::Bidirectional)
    }

    pub fn open_uni(&mut self) -> Result<StreamId, MuxError> {
        self.open_stream(Direction::Unidirectional)
    }

    fn open_stream(&mut self, direction: Direction) -> Result<StreamId, MuxError> {
        if self.closed {
            return Err(MuxError::ConnectionClosed);
        }
        let index = match direction {
            Direction::Bidirectional => self.next_local_bidi,
            Direction::Unidirectional => self.next_local_uni,
        };
        let stream_id =
            StreamId::from_parts(self.role, direction, index).ok_or(MuxError::StreamIdExhausted)?;
        if self.goaway.is_some() || self.sent_goaway.is_some() {
            return Err(MuxError::Draining { stream_id });
        }
        let kind = stream_kind(self.role, stream_id);
        let limit = match direction {
            Direction::Bidirectional => self.send_max_streams_bidi,
            Direction::Unidirectional => self.send_max_streams_uni,
        };
        if self.open_counts[kind] >= limit {
            return Err(MuxError::StreamLimit { stream_id });
        }
        match direction {
            Direction::Bidirectional => self.next_local_bidi += 1,
            Direction::Unidirectional => self.next_local_uni += 1,
        }
        self.insert_stream(stream_id);
        Ok(stream_id)
    }

    pub fn is_retired(&self, stream_id: StreamId) -> bool {
        let local = stream_id.initiator() == self.role;
        let next = match (local, stream_id.direction()) {
            (true, Direction::Bidirectional) => self.next_local_bidi,
            (true, Direction::Unidirectional) => self.next_local_uni,
            (false, Direction::Bidirectional) => self.next_peer_bidi,
            (false, Direction::Unidirectional) => self.next_peer_uni,
        };
        stream_id.index() < next && !self.streams.contains_key(&stream_id.value())
    }

    fn has_send_side(&self, stream_id: StreamId) -> bool {
        stream_id.direction() == Direction::Bidirectional || stream_id.initiator() == self.role
    }

    fn has_recv_side(&self, stream_id: StreamId) -> bool {
        stream_id.direction() == Direction::Bidirectional || stream_id.initiator() != self.role
    }

    pub fn send_capacity(&self, stream_id: StreamId) -> Result<u64, MuxError> {
        if self.is_retired(stream_id) && self.has_send_side(stream_id) {
            return Ok(0);
        }
        let stream = self
            .streams
            .get(&stream_id.value())
            .ok_or(MuxError::StreamState { stream_id })?;
        let send = stream.send.ok_or(MuxError::StreamState { stream_id })?;
        if send.is_closed() {
            return Ok(0);
        }
        let stream_credit = send.max_data.saturating_sub(send.sent);
        let connection_credit = self.send_max_data.saturating_sub(self.send_data_used);
        Ok(stream_credit.min(connection_credit))
    }

    pub fn send_data(
        &mut self,
        stream_id: StreamId,
        payload: &[u8],
        fin: bool,
    ) -> Result<(), MuxError> {
        if self.closed {
            return Err(MuxError::ConnectionClosed);
        }
        let len = usize_to_u64(payload.len(), Some(stream_id))?;
        let connection_end = self
            .send_data_used
            .checked_add(len)
            .ok_or(MuxError::FlowControl { stream_id: None })?;
        if connection_end > self.send_max_data {
            return Err(MuxError::FlowControl { stream_id: None });
        }
        {
            let stream = self
                .streams
                .get_mut(&stream_id.value())
                .ok_or(MuxError::StreamState { stream_id })?;
            let send = stream
                .send
                .as_mut()
                .ok_or(MuxError::StreamState { stream_id })?;
            if send.is_closed() {
                return Err(MuxError::StreamState { stream_id });
            }
            let end = send.sent.checked_add(len).ok_or(MuxError::FlowControl {
                stream_id: Some(stream_id),
            })?;
            if end > send.max_data {
                return Err(MuxError::FlowControl {
                    stream_id: Some(stream_id),
                });
            }
            send.sent = end;
            if fin {
                send.finished = true;
            }
        }
        self.send_data_used = connection_end;
        self.mark_closed_if_done(stream_id);
        Ok(())
    }

    pub fn reset_stream(&mut self, stream_id: StreamId) -> Result<u64, MuxError> {
        if self.closed {
            return Err(MuxError::ConnectionClosed);
        }
        let final_size = {
            let stream = self
                .streams
                .get_mut(&stream_id.value())
                .ok_or(MuxError::StreamState { stream_id })?;
            let send = stream
                .send
                .as_mut()
                .ok_or(MuxError::StreamState { stream_id })?;
            if send.is_closed() {
                return Err(MuxError::StreamState { stream_id });
            }
            send.reset = true;
            send.sent
        };
        self.mark_closed_if_done(stream_id);
        Ok(final_size)
    }

    pub fn set_priority(
        &mut self,
        stream_id: StreamId,
        urgency: Urgency,
        incremental: bool,
    ) -> Result<(), MuxError> {
        let stream = self
            .streams
            .get_mut(&stream_id.value())
            .ok_or(MuxError::StreamState { stream_id })?;
        stream.priority = Priority {
            urgency,
            incremental,
        };
        Ok(())
    }

    pub fn stream(&self, stream_id: StreamId) -> Option<StreamState> {
        self.streams.get(&stream_id.value()).copied()
    }

    pub fn open_stream_count(&self, role: Role, direction: Direction) -> u64 {
        self.open_counts[kind_index(role == self.role, direction)]
    }

    pub fn grant_data(&mut self, increment: u64) -> Result<u64, MuxError> {
        add_limit(&mut self.recv_max_data, increment, None)?;
        Ok(increment)
    }

    pub fn grant_stream_data(
        &mut self,
        stream_id: StreamId,
        increment: u64,
    ) -> Result<u64, MuxError> {
        let stream = self
            .streams
            .get_mut(&stream_id.value())
            .ok_or(MuxError::StreamState { stream_id })?;
        let recv = stream
            .recv
            .as_mut()
            .ok_or(MuxError::StreamState { stream_id })?;
        add_limit(&mut recv.max_data, increment, Some(stream_id))?;
        Ok(increment)
    }

    pub fn grant_streams(&mut self, direction: Direction, increment: u64) -> Result<u64, MuxError> {
        match direction {
            Direction::Bidirectional => {
                add_limit(&mut self.recv_max_streams_bidi, increment, None)?
            }
            Direction::Unidirectional => {
                add_limit(&mut self.recv_max_streams_uni, increment, None)?
            }
        }
        Ok(increment)
    }

    pub fn receive_frame<'a>(&mut self, frame: Frame<'a>) -> Result<MuxEvent<'a>, MuxError> {
        if self.closed && !matches!(frame, Frame::Padding { .. }) {
            return Err(MuxError::ConnectionClosed);
        }
        if let Some(cutoffs) = self.sent_goaway {
            let stream_id = match frame {
                Frame::Data { stream_id, .. }
                | Frame::ResetStream { stream_id, .. }
                | Frame::StopSending { stream_id, .. }
                | Frame::MaxStreamData { stream_id, .. }
                | Frame::StreamPriority { stream_id, .. }
                | Frame::StreamDataBlocked { stream_id, .. } => Some(StreamId::new(stream_id)),
                _ => None,
            };
            if stream_id.is_some_and(|id| {
                id.initiator() != self.role && !cutoffs.accepts(id.direction(), id.index())
            }) {
                return Ok(MuxEvent::Ignored);
            }
        }
        match frame {
            Frame::Padding { len } => Ok(MuxEvent::Padding { len }),
            Frame::Ping { nonce, ack } => Ok(MuxEvent::Ping { nonce, ack }),
            Frame::GoAway {
                cutoffs,
                code,
                reason,
            } => {
                if cutoffs.bidirectional > self.next_local_bidi
                    || cutoffs.unidirectional > self.next_local_uni
                    || self.goaway.is_some_and(|previous| cutoffs != previous)
                {
                    return Err(MuxError::Protocol);
                }
                self.goaway = Some(cutoffs);
                let role = self.role;
                let open_counts = &mut self.open_counts;
                self.streams.retain(|_, stream| {
                    let id = stream.id;
                    if id.initiator() == role && !cutoffs.accepts(id.direction(), id.index()) {
                        open_counts[stream_kind(role, id)] -= 1;
                        return false;
                    }
                    true
                });
                Ok(MuxEvent::GoAway {
                    cutoffs,
                    code,
                    reason,
                })
            }
            Frame::ConnectionClose { code, reason } => {
                self.closed = true;
                Ok(MuxEvent::ConnectionClose { code, reason })
            }
            Frame::MaxData { increment } => {
                add_limit(&mut self.send_max_data, increment, None)?;
                Ok(MuxEvent::MaxData { increment })
            }
            Frame::MaxStreams {
                direction,
                increment,
            } => {
                match direction {
                    Direction::Bidirectional => {
                        add_limit(&mut self.send_max_streams_bidi, increment, None)?
                    }
                    Direction::Unidirectional => {
                        add_limit(&mut self.send_max_streams_uni, increment, None)?
                    }
                }
                Ok(MuxEvent::MaxStreams {
                    direction,
                    increment,
                })
            }
            Frame::Data {
                stream_id,
                fin,
                payload,
            } => self.receive_data(StreamId::new(stream_id), fin, payload),
            Frame::ResetStream {
                stream_id,
                code,
                final_size,
            } => self.receive_reset(StreamId::new(stream_id), code, final_size),
            Frame::StopSending { stream_id, code } => {
                self.receive_stop_sending(StreamId::new(stream_id), code)
            }
            Frame::MaxStreamData {
                stream_id,
                increment,
            } => {
                let stream_id = StreamId::new(stream_id);
                if self.is_retired(stream_id) && self.has_send_side(stream_id) {
                    return Ok(MuxEvent::Ignored);
                }
                let stream = self
                    .streams
                    .get_mut(&stream_id.value())
                    .ok_or(MuxError::StreamState { stream_id })?;
                let send = stream
                    .send
                    .as_mut()
                    .ok_or(MuxError::StreamState { stream_id })?;
                add_limit(&mut send.max_data, increment, Some(stream_id))?;
                Ok(MuxEvent::MaxStreamData {
                    stream_id,
                    increment,
                })
            }
            Frame::StreamPriority {
                stream_id,
                urgency,
                incremental,
            } => {
                let stream_id = StreamId::new(stream_id);
                if self.is_retired(stream_id) {
                    return Ok(MuxEvent::Ignored);
                }
                let stream = self
                    .streams
                    .get_mut(&stream_id.value())
                    .ok_or(MuxError::StreamState { stream_id })?;
                stream.priority = Priority {
                    urgency,
                    incremental,
                };
                Ok(MuxEvent::Priority {
                    stream_id,
                    urgency,
                    incremental,
                })
            }
            Frame::StreamDataBlocked { stream_id, limit } => {
                let stream_id = StreamId::new(stream_id);
                if !self.has_recv_side(stream_id) {
                    return Err(MuxError::StreamState { stream_id });
                }
                if self.is_retired(stream_id) {
                    return Ok(MuxEvent::Ignored);
                }
                if !self.streams.contains_key(&stream_id.value()) {
                    return Err(MuxError::StreamState { stream_id });
                }
                Ok(MuxEvent::StreamDataBlocked { stream_id, limit })
            }
            Frame::DataBlocked { limit } => Ok(MuxEvent::DataBlocked { limit }),
            Frame::Unknown { .. } => Ok(MuxEvent::Ignored),
        }
    }

    fn receive_data<'a>(
        &mut self,
        stream_id: StreamId,
        fin: bool,
        payload: &'a [u8],
    ) -> Result<MuxEvent<'a>, MuxError> {
        let mut opened = false;
        if !self.streams.contains_key(&stream_id.value()) {
            self.open_peer_stream(stream_id)?;
            opened = true;
        }
        let len = usize_to_u64(payload.len(), Some(stream_id))?;
        let mut ignored = false;
        {
            let stream = self
                .streams
                .get_mut(&stream_id.value())
                .ok_or(MuxError::StreamState { stream_id })?;
            let recv = stream
                .recv
                .as_mut()
                .ok_or(MuxError::StreamState { stream_id })?;
            let end = recv
                .received
                .checked_add(len)
                .ok_or(MuxError::FlowControl {
                    stream_id: Some(stream_id),
                })?;
            if let Some(final_size) = recv.final_size {
                if end > final_size || (fin && end != final_size) {
                    return Err(MuxError::FinalSize {
                        stream_id,
                        expected: final_size,
                        actual: end,
                    });
                }
                if recv.reset {
                    recv.received = end;
                    ignored = true;
                } else if recv.finished {
                    return Err(MuxError::StreamState { stream_id });
                }
            }
            if !ignored {
                if end > recv.max_data {
                    return Err(MuxError::FlowControl {
                        stream_id: Some(stream_id),
                    });
                }
                let connection_end = self
                    .recv_data_used
                    .checked_add(len)
                    .ok_or(MuxError::FlowControl { stream_id: None })?;
                if connection_end > self.recv_max_data {
                    return Err(MuxError::FlowControl { stream_id: None });
                }
                recv.received = end;
                self.recv_data_used = connection_end;
                if fin {
                    recv.final_size = Some(end);
                    recv.finished = true;
                }
            }
        }
        if !ignored {
            self.mark_closed_if_done(stream_id);
        }
        if ignored {
            Ok(MuxEvent::Ignored)
        } else {
            Ok(MuxEvent::Data {
                stream_id,
                fin,
                payload,
                opened,
            })
        }
    }

    fn receive_reset(
        &mut self,
        stream_id: StreamId,
        code: ErrorCode,
        final_size: u64,
    ) -> Result<MuxEvent<'static>, MuxError> {
        if self.is_retired(stream_id) && self.has_recv_side(stream_id) {
            return Ok(MuxEvent::Ignored);
        }
        let mut unreceived = 0;
        {
            let stream = self
                .streams
                .get_mut(&stream_id.value())
                .ok_or(MuxError::StreamState { stream_id })?;
            let recv = stream
                .recv
                .as_mut()
                .ok_or(MuxError::StreamState { stream_id })?;
            if let Some(expected) = recv.final_size
                && expected != final_size
            {
                return Err(MuxError::FinalSize {
                    stream_id,
                    expected,
                    actual: final_size,
                });
            }
            if recv.received > final_size {
                return Err(MuxError::FinalSize {
                    stream_id,
                    expected: final_size,
                    actual: recv.received,
                });
            }
            if !recv.reset {
                if final_size > recv.max_data {
                    return Err(MuxError::FlowControl {
                        stream_id: Some(stream_id),
                    });
                }
                let delta = final_size - recv.received;
                let connection_end = self
                    .recv_data_used
                    .checked_add(delta)
                    .ok_or(MuxError::FlowControl { stream_id: None })?;
                if connection_end > self.recv_max_data {
                    return Err(MuxError::FlowControl { stream_id: None });
                }
                self.recv_data_used = connection_end;
                unreceived = delta;
            }
            recv.final_size = Some(final_size);
            recv.reset = true;
        }
        self.mark_closed_if_done(stream_id);
        Ok(MuxEvent::StreamReset {
            stream_id,
            code,
            unreceived,
        })
    }

    fn receive_stop_sending(
        &mut self,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<MuxEvent<'static>, MuxError> {
        if self.is_retired(stream_id) && self.has_send_side(stream_id) {
            return Ok(MuxEvent::Ignored);
        }
        let stream = self
            .streams
            .get(&stream_id.value())
            .ok_or(MuxError::StreamState { stream_id })?;
        if stream.send.is_none() {
            return Err(MuxError::StreamState { stream_id });
        }
        Ok(MuxEvent::StopSending { stream_id, code })
    }

    fn open_peer_stream(&mut self, stream_id: StreamId) -> Result<(), MuxError> {
        if stream_id.initiator() == self.role {
            return Err(MuxError::StreamState { stream_id });
        }
        let direction = stream_id.direction();
        let index = stream_id.index();
        let next = match direction {
            Direction::Bidirectional => self.next_peer_bidi,
            Direction::Unidirectional => self.next_peer_uni,
        };
        if index != next {
            return Err(MuxError::StreamState { stream_id });
        }
        let kind = stream_kind(self.role, stream_id);
        let limit = match direction {
            Direction::Bidirectional => self.recv_max_streams_bidi,
            Direction::Unidirectional => self.recv_max_streams_uni,
        };
        if self.open_counts[kind] >= limit {
            return Err(MuxError::StreamLimit { stream_id });
        }
        match direction {
            Direction::Bidirectional => self.next_peer_bidi += 1,
            Direction::Unidirectional => self.next_peer_uni += 1,
        }
        self.insert_stream(stream_id);
        Ok(())
    }

    fn insert_stream(&mut self, stream_id: StreamId) {
        let send = if self.has_send_side(stream_id) {
            Some(SendState {
                max_data: self.peer.initial_max_stream_data,
                sent: 0,
                finished: false,
                reset: false,
            })
        } else {
            None
        };
        let recv = if self.has_recv_side(stream_id) {
            Some(RecvState {
                max_data: self.local.initial_max_stream_data,
                received: 0,
                final_size: None,
                finished: false,
                reset: false,
            })
        } else {
            None
        };
        let kind = stream_kind(self.role, stream_id);
        self.open_counts[kind] += 1;
        self.streams.insert(
            stream_id.value(),
            StreamState {
                id: stream_id,
                send,
                recv,
                priority: Priority::DEFAULT,
            },
        );
    }

    fn mark_closed_if_done(&mut self, stream_id: StreamId) {
        let kind = stream_kind(self.role, stream_id);
        let closed = self
            .streams
            .get(&stream_id.value())
            .is_some_and(|stream| stream.is_closed());
        if closed {
            self.streams.remove(&stream_id.value());
            self.open_counts[kind] -= 1;
        }
    }
}

fn add_limit(limit: &mut u64, increment: u64, stream_id: Option<StreamId>) -> Result<(), MuxError> {
    let next = limit
        .checked_add(increment)
        .ok_or(MuxError::FlowControl { stream_id })?;
    if next > crate::varint::MAX {
        return Err(MuxError::FlowControl { stream_id });
    }
    *limit = next;
    Ok(())
}

fn usize_to_u64(value: usize, stream_id: Option<StreamId>) -> Result<u64, MuxError> {
    u64::try_from(value).map_err(|_| MuxError::FlowControl { stream_id })
}
