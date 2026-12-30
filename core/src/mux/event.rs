use crate::error::ErrorCode;
use crate::frame::{Direction, StreamCutoffs, Urgency};

use super::stream::StreamId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxEvent<'a> {
    Data {
        stream_id: StreamId,
        fin: bool,
        payload: &'a [u8],
        opened: bool,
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
        reason: &'a [u8],
    },
    ConnectionClose {
        code: ErrorCode,
        reason: &'a [u8],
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
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxError {
    StreamIdExhausted,
    StreamLimit {
        stream_id: StreamId,
    },
    StreamState {
        stream_id: StreamId,
    },
    FlowControl {
        stream_id: Option<StreamId>,
    },
    FinalSize {
        stream_id: StreamId,
        expected: u64,
        actual: u64,
    },
    Draining {
        stream_id: StreamId,
    },
    ConnectionClosed,
    Protocol,
}

impl MuxError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::StreamIdExhausted | Self::StreamLimit { .. } => ErrorCode::LIMIT,
            Self::StreamState { .. } => ErrorCode::STATE,
            Self::FlowControl { .. } => ErrorCode::FLOW,
            Self::FinalSize { .. } => ErrorCode::FINAL_SIZE,
            Self::Draining { .. } => ErrorCode::SHUTTING_DOWN,
            Self::ConnectionClosed | Self::Protocol => ErrorCode::PROTOCOL,
        }
    }
}
