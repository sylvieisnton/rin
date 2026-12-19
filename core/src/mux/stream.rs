use crate::frame::{Direction, Urgency};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    const fn initiator_bit(self) -> u64 {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 <= crate::varint::MAX
    }

    pub const fn initiator(self) -> Role {
        if self.0 & 1 == 0 {
            Role::Client
        } else {
            Role::Server
        }
    }

    pub const fn direction(self) -> Direction {
        if self.0 & 2 == 0 {
            Direction::Bidirectional
        } else {
            Direction::Unidirectional
        }
    }

    pub const fn index(self) -> u64 {
        self.0 >> 2
    }

    pub const fn from_parts(initiator: Role, direction: Direction, index: u64) -> Option<Self> {
        if index > (crate::varint::MAX >> 2) {
            return None;
        }
        let direction_bit = match direction {
            Direction::Bidirectional => 0,
            Direction::Unidirectional => 1,
        };
        Some(Self(
            (index << 2) | initiator.initiator_bit() | (direction_bit << 1),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    pub urgency: Urgency,
    pub incremental: bool,
}

impl Priority {
    pub const DEFAULT: Self = Self {
        urgency: Urgency::U3,
        incremental: true,
    };
}

impl Default for Priority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendState {
    pub max_data: u64,
    pub sent: u64,
    pub finished: bool,
    pub reset: bool,
}

impl SendState {
    pub const fn is_closed(self) -> bool {
        self.finished || self.reset
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvState {
    pub max_data: u64,
    pub received: u64,
    pub final_size: Option<u64>,
    pub finished: bool,
    pub reset: bool,
}

impl RecvState {
    pub const fn is_closed(self) -> bool {
        self.finished || self.reset
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamState {
    pub id: StreamId,
    pub send: Option<SendState>,
    pub recv: Option<RecvState>,
    pub priority: Priority,
    pub open: bool,
}

impl StreamState {
    pub const fn is_closed(self) -> bool {
        let send_closed = match self.send {
            Some(send) => send.is_closed(),
            None => true,
        };
        let recv_closed = match self.recv {
            Some(recv) => recv.is_closed(),
            None => true,
        };
        send_closed && recv_closed
    }
}

const LOCAL_2: usize = 0;
const LOCAL_1: usize = 1;
const PEER_2: usize = 2;
const PEER_1: usize = 3;

pub(super) fn stream_kind(role: Role, stream_id: StreamId) -> usize {
    kind_index(stream_id.initiator() == role, stream_id.direction())
}

pub(super) const fn kind_index(local: bool, direction: Direction) -> usize {
    match (local, direction) {
        (true, Direction::Bidirectional) => LOCAL_2,
        (true, Direction::Unidirectional) => LOCAL_1,
        (false, Direction::Bidirectional) => PEER_2,
        (false, Direction::Unidirectional) => PEER_1,
    }
}
