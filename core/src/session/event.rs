use crate::error::ErrorCode;
use crate::frame::{Direction, StreamCutoffs, Urgency};
use crate::mux::{MuxEvent, StreamId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    ClientAuthenticated,
    RetryRequired,
    HandshakeComplete,
    HandshakeFailed {
        code: ErrorCode,
    },
    Retry {
        retry_nonce: [u8; 32],
        cookie: Vec<u8>,
    },
    StreamData {
        stream_id: StreamId,
        fin: bool,
        opened: bool,
        payload: Vec<u8>,
    },
    StreamReset {
        stream_id: StreamId,
        code: ErrorCode,
        unreceived: u64,
    },
    StopSending {
        stream_id: StreamId,
        code: ErrorCode,
    },
    Ping {
        nonce: u64,
        ack: bool,
    },
    GoAway {
        cutoffs: StreamCutoffs,
        code: ErrorCode,
        reason: Vec<u8>,
    },
    ConnectionClose {
        code: ErrorCode,
        reason: Vec<u8>,
    },
    MaxData {
        increment: u64,
    },
    MaxStreamData {
        stream_id: StreamId,
        increment: u64,
    },
    MaxStreams {
        direction: Direction,
        increment: u64,
    },
    StreamDataBlocked {
        stream_id: StreamId,
        limit: u64,
    },
    DataBlocked {
        limit: u64,
    },
    Priority {
        stream_id: StreamId,
        urgency: Urgency,
        incremental: bool,
    },
    Padding {
        len: usize,
    },
    KeyUpdate {
        generation: u32,
    },
    Datagram {
        flow_id: u64,
        payload: Vec<u8>,
    },
    Ignored,
}

impl SessionEvent {
    pub(super) fn from_mux(event: MuxEvent<'_>) -> Self {
        match event {
            MuxEvent::Data {
                stream_id,
                fin,
                payload,
                opened,
            } => Self::StreamData {
                stream_id,
                fin,
                opened,
                payload: payload.to_vec(),
            },
            MuxEvent::StreamReset {
                stream_id,
                code,
                unreceived,
            } => Self::StreamReset {
                stream_id,
                code,
                unreceived,
            },
            MuxEvent::StopSending { stream_id, code } => Self::StopSending { stream_id, code },
            MuxEvent::Ping { nonce, ack } => Self::Ping { nonce, ack },
            MuxEvent::GoAway {
                cutoffs,
                code,
                reason,
            } => Self::GoAway {
                cutoffs,
                code,
                reason: reason.to_vec(),
            },
            MuxEvent::ConnectionClose { code, reason } => Self::ConnectionClose {
                code,
                reason: reason.to_vec(),
            },
            MuxEvent::MaxData { increment } => Self::MaxData { increment },
            MuxEvent::MaxStreamData {
                stream_id,
                increment,
            } => Self::MaxStreamData {
                stream_id,
                increment,
            },
            MuxEvent::MaxStreams {
                direction,
                increment,
            } => Self::MaxStreams {
                direction,
                increment,
            },
            MuxEvent::StreamDataBlocked { stream_id, limit } => {
                Self::StreamDataBlocked { stream_id, limit }
            }
            MuxEvent::DataBlocked { limit } => Self::DataBlocked { limit },
            MuxEvent::Priority {
                stream_id,
                urgency,
                incremental,
            } => Self::Priority {
                stream_id,
                urgency,
                incremental,
            },
            MuxEvent::Padding { len } => Self::Padding { len },
            MuxEvent::Ignored => Self::Ignored,
        }
    }
}
