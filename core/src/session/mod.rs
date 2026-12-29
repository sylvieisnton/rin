use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::camouflage::{Shaper, ShapingConfig, TrafficDirection, pad_to, shape_seed};
use crate::crypto::TrafficSecrets;
use crate::frame::Frame;
use crate::mux::{Mux, MuxLimits, Role};
use crate::params::SessionParams;
use crate::record::{RecordType, records};
use crate::secure::RecordCipher;
use crate::varint;

use self::datagram::Datagrams;

mod config;
mod datagram;
mod error;
mod event;
mod handshake;
mod streams;
mod transport;

pub use self::config::{ClientAuth, ClientConfig, RetrySettings, ServerConfig};
pub use self::datagram::DatagramError;
pub use self::error::SessionError;
pub use self::event::SessionEvent;
pub use self::transport::TransportError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    WaitClientHello,
    WaitServerHello,
    WaitFinished,
    Established,
    Draining,
    Closing,
    Closed,
}

pub struct Session {
    role: Role,
    state: SessionState,
    client: Option<ClientConfig>,
    server: Option<ServerConfig>,
    retry_nonce: [u8; 32],
    retry_cookie: Vec<u8>,
    ch_body: Vec<u8>,
    sh_body: Vec<u8>,
    transcript: [u8; 32],
    traffic: Option<TrafficSecrets>,
    send_cipher: Option<RecordCipher>,
    recv_cipher: Option<RecordCipher>,
    datagrams: Option<Datagrams>,
    mux: Option<Mux>,
    outbound: VecDeque<Vec<u8>>,
    pending_frames: VecDeque<Vec<u8>>,
    send_max_record_size: usize,
    shaper: Option<Shaper>,
    recv_shaper: Option<Shaper>,
    close_queued: bool,
    idle_timeout: Duration,
    last_activity: Instant,
}

impl Session {
    pub fn new_client(config: ClientConfig) -> Result<Self, SessionError> {
        let idle_timeout = Duration::from_millis(u64::from(config.idle_timeout_ms));
        let mut session = Self {
            role: Role::Client,
            state: SessionState::WaitServerHello,
            client: Some(config),
            server: None,
            retry_nonce: [0; 32],
            retry_cookie: Vec::new(),
            ch_body: Vec::new(),
            sh_body: Vec::new(),
            transcript: [0; 32],
            traffic: None,
            send_cipher: None,
            recv_cipher: None,
            datagrams: None,
            mux: None,
            outbound: VecDeque::new(),
            pending_frames: VecDeque::new(),
            send_max_record_size: 16_384,
            shaper: None,
            recv_shaper: None,
            close_queued: false,
            idle_timeout,
            last_activity: Instant::now(),
        };
        session.queue_client_hello()?;
        Ok(session)
    }

    pub fn new_server(config: ServerConfig) -> Self {
        let idle_timeout = Duration::from_millis(u64::from(config.idle_timeout_ms));
        Self {
            role: Role::Server,
            state: SessionState::WaitClientHello,
            client: None,
            server: Some(config),
            retry_nonce: [0; 32],
            retry_cookie: Vec::new(),
            ch_body: Vec::new(),
            sh_body: Vec::new(),
            transcript: [0; 32],
            traffic: None,
            send_cipher: None,
            recv_cipher: None,
            datagrams: None,
            mux: None,
            outbound: VecDeque::new(),
            pending_frames: VecDeque::new(),
            send_max_record_size: 16_384,
            shaper: None,
            recv_shaper: None,
            close_queued: false,
            idle_timeout,
            last_activity: Instant::now(),
        }
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn state(&self) -> SessionState {
        self.state
    }

    pub const fn is_established(&self) -> bool {
        matches!(
            self.state,
            SessionState::Established | SessionState::Draining
        )
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.state, SessionState::Closed)
    }

    pub fn idle_deadline(&self) -> Instant {
        self.last_activity + self.idle_timeout
    }

    pub fn is_idle(&self, now: Instant) -> bool {
        now >= self.idle_deadline()
    }

    pub fn enable_shaping(
        &mut self,
        mut shaping_config: ShapingConfig,
    ) -> Result<(), SessionError> {
        let traffic_secrets = self
            .traffic
            .ok_or(SessionError::WrongState { state: self.state })?;
        let (send_secret, send_direction, recv_secret, recv_direction) = match self.role {
            Role::Client => (
                &traffic_secrets.c2s,
                TrafficDirection::ClientToServer,
                &traffic_secrets.s2c,
                TrafficDirection::ServerToClient,
            ),
            Role::Server => (
                &traffic_secrets.s2c,
                TrafficDirection::ServerToClient,
                &traffic_secrets.c2s,
                TrafficDirection::ClientToServer,
            ),
        };
        let send_seed = shape_seed(send_secret, 0, send_direction)?;
        let recv_seed = shape_seed(recv_secret, 0, recv_direction)?;
        shaping_config.max_record_size = shaping_config
            .max_record_size
            .min(u32::try_from(self.send_max_record_size).unwrap_or(u32::MAX));
        self.shaper = Some(Shaper::new(shaping_config.clone(), send_seed)?);
        self.recv_shaper = Some(Shaper::new(shaping_config, recv_seed)?);
        Ok(())
    }

    pub fn next_send_delay(&mut self) -> Option<Duration> {
        let send_shaper = self.shaper.as_mut()?;
        if self.close_queued
            || !matches!(
                self.state,
                SessionState::Established | SessionState::Draining
            )
        {
            return Some(Duration::ZERO);
        }
        Some(send_shaper.next_delay())
    }

    pub fn cover_traffic(&mut self, now_ms: u64, idle: bool) -> Result<bool, SessionError> {
        if !matches!(
            self.state,
            SessionState::Established | SessionState::Draining
        ) {
            return Ok(false);
        }
        let Some(shaper) = self.shaper.as_mut() else {
            return Ok(false);
        };
        if !shaper.cover_due(now_ms, idle) {
            return Ok(false);
        }
        let target = shaper.target_size(0)?.max(4);
        let mut plaintext = Vec::new();
        pad_to(&mut plaintext, target)?;
        let mut record = Vec::new();
        self.send_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?
            .encrypt(RecordType::APPLICATION, &plaintext, &mut record)?;
        if !shaper.charge_cover(now_ms, record.len()) {
            return Ok(false);
        }
        self.outbound.push_back(record);
        self.touch();
        Ok(true)
    }

    pub fn poll_transmit(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        self.flush_frames()?;
        if let Some(datagrams) = &mut self.datagrams {
            datagrams.expire_previous(Instant::now());
        }
        if let Some(record) = self.outbound.pop_front() {
            if record.first() == Some(&RecordType::KEY_UPDATE.to_u8())
                && let Some(datagrams) = &mut self.datagrams
            {
                datagrams.note_transmitted_update();
            }
            self.touch();
            if let Some(send_shaper) = self.shaper.as_mut() {
                send_shaper.note_sent();
            }
            return Ok(Some(record));
        }
        if self.state == SessionState::Closing {
            self.state = SessionState::Closed;
        }
        Ok(None)
    }

    pub fn receive(&mut self, input: &[u8]) -> Result<Vec<SessionEvent>, SessionError> {
        let mut events = Vec::new();
        for record in records(input) {
            let record = record?;
            self.receive_record(record, &mut events)?;
            if self.state == SessionState::Closed {
                break;
            }
        }
        self.touch();
        Ok(events)
    }

    fn queue_plaintext(&mut self, ty: RecordType, body: &[u8]) -> Result<(), SessionError> {
        let mut record = Vec::new();
        record.push(ty.to_u8());
        varint::encode_into(body.len() as u64, &mut record)?;
        record.extend_from_slice(body);
        self.outbound.push_back(record);
        self.touch();
        Ok(())
    }

    fn queue_protected(&mut self, ty: RecordType, plaintext: &[u8]) -> Result<(), SessionError> {
        let cipher = self
            .send_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?;
        let mut record = Vec::new();
        cipher.encrypt(ty, plaintext, &mut record)?;
        self.outbound.push_back(record);
        self.touch();
        Ok(())
    }

    fn queue_frame(&mut self, frame: Frame<'_>) -> Result<(), SessionError> {
        if matches!(frame, Frame::ConnectionClose { .. }) {
            self.close_queued = true;
        }
        let mut encoded = Vec::new();
        frame.encode(&mut encoded)?;
        self.pending_frames.push_back(encoded);
        Ok(())
    }

    fn flush_frames(&mut self) -> Result<(), SessionError> {
        if self.pending_frames.is_empty() {
            return Ok(());
        }
        let cipher = self
            .send_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?;
        let budget = self.send_max_record_size;
        loop {
            let mut plaintext = Vec::new();
            while let Some(frame) = self.pending_frames.front() {
                if plaintext.len() + frame.len() > budget {
                    if plaintext.is_empty() {
                        return Err(SessionError::FrameTooLarge {
                            size: frame.len(),
                            limit: budget,
                        });
                    }
                    break;
                }
                plaintext.extend_from_slice(frame);
                self.pending_frames.pop_front();
            }
            if plaintext.is_empty() {
                break;
            }
            if let Some(shaper) = self.shaper.as_mut() {
                shaper.pad(&mut plaintext)?;
            }
            let mut record = Vec::new();
            cipher.encrypt(RecordType::APPLICATION, &plaintext, &mut record)?;
            self.outbound.push_back(record);
        }
        Ok(())
    }

    fn mux_mut(&mut self) -> Result<&mut Mux, SessionError> {
        self.mux
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }
}

fn peer_mux_limits(params: &SessionParams<'_>) -> MuxLimits {
    MuxLimits::new(
        params.initial_max_streams_bidi(),
        params.initial_max_streams_uni(),
        params.initial_max_data(),
        params.initial_max_stream_data(),
    )
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}
