use crate::error::ErrorCode;
use crate::frame::{Direction, Frame, Urgency};
use crate::mux::{MuxError, StreamId};
use crate::params::FEATURE_STREAM_PRIORITY;
use crate::service::ServiceId;
use crate::varint;

use super::{Session, SessionError, SessionState, Transmit};

impl Session {
    pub fn open_bidi(&mut self) -> Result<StreamId, SessionError> {
        self.mux_mut()?.open_bidi().map_err(SessionError::Mux)
    }

    pub fn open_uni(&mut self) -> Result<StreamId, SessionError> {
        self.mux_mut()?.open_uni().map_err(SessionError::Mux)
    }

    pub fn open_service(&mut self, service: ServiceId) -> Result<StreamId, SessionError> {
        let stream = self.open_bidi()?;
        let mut body = Vec::new();
        varint::encode_into(service.to_u64(), &mut body)?;
        self.send_data(stream, &body, false)?;
        Ok(stream)
    }

    pub fn is_stream_closed(&self, stream_id: StreamId) -> bool {
        self.mux
            .as_ref()
            .is_some_and(|mux| mux.is_retired(stream_id))
    }

    pub fn send_capacity(&self, stream_id: StreamId) -> Result<u64, SessionError> {
        self.mux
            .as_ref()
            .ok_or(SessionError::WrongState { state: self.state })?
            .send_capacity(stream_id)
            .map_err(SessionError::Mux)
    }

    pub fn data_payload_limit(&self, stream_id: StreamId) -> usize {
        super::data_budget(stream_id.value(), self.data_frame_budget())
    }

    pub fn send_data(
        &mut self,
        stream_id: StreamId,
        mut payload: &[u8],
        fin: bool,
    ) -> Result<(), SessionError> {
        if payload.is_empty() {
            if fin {
                self.mux_mut()?.send_data(stream_id, &[], true)?;
                self.queue_frame(Frame::Data {
                    stream_id: stream_id.value(),
                    fin: true,
                    payload: &[],
                })?;
                self.retire_finished_datagram_stream(stream_id);
            }
            return Ok(());
        }
        let capacity = self.mux_mut()?.send_capacity(stream_id)?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > capacity {
            return Err(SessionError::Mux(MuxError::FlowControl {
                stream_id: Some(stream_id),
            }));
        }
        while !payload.is_empty() {
            let capacity = self.mux_mut()?.send_capacity(stream_id)?;
            if capacity == 0 {
                return Err(SessionError::Mux(MuxError::FlowControl {
                    stream_id: Some(stream_id),
                }));
            }
            let take = payload
                .len()
                .min(usize::try_from(capacity).unwrap_or(usize::MAX))
                .min(super::data_budget(
                    stream_id.value(),
                    self.data_frame_budget(),
                ));
            let chunk = &payload[..take];
            let last = take == payload.len();
            self.mux_mut()?.send_data(stream_id, chunk, fin && last)?;
            self.queue_frame(Frame::Data {
                stream_id: stream_id.value(),
                fin: fin && last,
                payload: chunk,
            })?;
            payload = &payload[take..];
        }
        if fin {
            self.retire_finished_datagram_stream(stream_id);
        }
        Ok(())
    }

    pub fn reset_stream(
        &mut self,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        if self.mux_mut()?.is_retired(stream_id) {
            return Ok(());
        }
        let final_size = self.mux_mut()?.reset_stream(stream_id)?;
        self.retire_datagram_stream(stream_id);
        self.queue_frame(Frame::ResetStream {
            stream_id: stream_id.value(),
            code,
            final_size,
        })
    }

    pub fn stop_sending(
        &mut self,
        stream_id: StreamId,
        code: ErrorCode,
    ) -> Result<(), SessionError> {
        let has_recv =
            stream_id.direction() == Direction::Bidirectional || stream_id.initiator() != self.role;
        if !has_recv {
            return Err(SessionError::Mux(MuxError::StreamState { stream_id }));
        }
        if self.mux_mut()?.is_retired(stream_id) {
            return Ok(());
        }
        if self.mux_mut()?.stream(stream_id).is_none() {
            return Err(SessionError::Mux(MuxError::StreamState { stream_id }));
        }
        self.queue_frame(Frame::StopSending {
            stream_id: stream_id.value(),
            code,
        })
    }

    pub fn ping(&mut self, nonce: u64) -> Result<(), SessionError> {
        self.queue_frame(Frame::Ping { nonce, ack: false })
    }

    pub fn pong(&mut self, nonce: u64) -> Result<(), SessionError> {
        self.queue_frame(Frame::Ping { nonce, ack: true })
    }

    pub fn grant_data(&mut self, increment: u64) -> Result<(), SessionError> {
        self.mux_mut()?.grant_data(increment)?;
        self.queue_frame(Frame::MaxData { increment })
    }

    pub fn grant_stream_data(
        &mut self,
        stream_id: StreamId,
        increment: u64,
    ) -> Result<(), SessionError> {
        if self.mux_mut()?.is_retired(stream_id) {
            return Ok(());
        }
        self.mux_mut()?.grant_stream_data(stream_id, increment)?;
        self.queue_frame(Frame::MaxStreamData {
            stream_id: stream_id.value(),
            increment,
        })
    }

    pub fn grant_streams(
        &mut self,
        direction: Direction,
        increment: u64,
    ) -> Result<(), SessionError> {
        self.mux_mut()?.grant_streams(direction, increment)?;
        self.queue_frame(Frame::MaxStreams {
            direction,
            increment,
        })
    }

    pub fn set_priority(
        &mut self,
        stream_id: StreamId,
        urgency: Urgency,
        incremental: bool,
    ) -> Result<(), SessionError> {
        if self.negotiated_features & FEATURE_STREAM_PRIORITY == 0 {
            return Err(SessionError::UnofferedFeatures);
        }
        if self.mux_mut()?.is_retired(stream_id) {
            return Ok(());
        }
        self.mux_mut()?
            .set_priority(stream_id, urgency, incremental)?;
        self.queue_frame(Frame::StreamPriority {
            stream_id: stream_id.value(),
            urgency,
            incremental,
        })
    }

    pub fn key_update(&mut self) -> Result<u32, SessionError> {
        if !self.is_established() {
            return Err(SessionError::WrongState { state: self.state });
        }
        self.flush_frames()?;
        self.queue_key_update()
    }

    pub(super) fn queue_key_update(&mut self) -> Result<u32, SessionError> {
        let next_epoch = self
            .datagrams
            .as_ref()
            .map(super::Datagrams::next_send)
            .transpose()?;
        let cipher = self
            .send_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?;
        let (job, generation) = cipher.prepare_key_update()?;
        if let (Some(datagrams), Some(epoch)) = (&mut self.datagrams, next_epoch) {
            datagrams.advance_send(epoch);
        }
        self.outbound.push_back(Transmit::Seal(job));
        Ok(generation)
    }

    pub fn goaway(&mut self, code: ErrorCode, reason: &[u8]) -> Result<(), SessionError> {
        let cutoffs = self.mux_mut()?.peer_cutoffs();
        self.queue_frame(Frame::GoAway {
            cutoffs,
            code,
            reason,
        })?;
        self.mux_mut()?.start_drain();
        self.state = SessionState::Draining;
        Ok(())
    }

    pub fn close(&mut self, code: ErrorCode, reason: &[u8]) -> Result<(), SessionError> {
        if self.state == SessionState::Closed {
            return Ok(());
        }
        self.queue_frame(Frame::ConnectionClose { code, reason })?;
        self.datagrams = None;
        self.state = SessionState::Closing;
        Ok(())
    }
}
