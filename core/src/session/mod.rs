use std::collections::VecDeque;
use std::time::Duration;

use crate::time::Instant;

use crate::auth::VerifiedClient;
use crate::camouflage::{
    PaddingMode, ProfileId, ProfilePolicy, Shaper, ShapingConfig, ShapingError, TimingMode, pad_to,
};
use crate::crypto::TrafficSecrets;
use crate::frame::{Frame, frames};
use crate::mux::{Mux, MuxLimits, Role};
use crate::params::{ParamsError, SessionParams, TYPE_PROFILE_SELECTED};
use crate::record::{RecordType, records};
use crate::secure::{AEAD_TAG_SIZE, RecordCipher};
use crate::varint;

use self::datagram::Datagrams;

mod config;
mod datagram;
mod error;
mod event;
mod handshake;
mod pipeline;
mod streams;
mod transport;

pub use self::config::{ClientAuth, ClientConfig, RetrySettings, ServerConfig};
pub use self::datagram::DatagramError;
pub use self::error::SessionError;
pub use self::event::SessionEvent;
pub use self::pipeline::{ReceiveJob, ReceivedRecord, Transmit};
pub use self::transport::TransportError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    WaitClientHello,
    WaitAccept,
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
    peer_params: Vec<u8>,
    client_eph: [u8; 32],
    verified_client: Option<VerifiedClient>,
    traffic: Option<TrafficSecrets>,
    send_cipher: Option<RecordCipher>,
    recv_cipher: Option<RecordCipher>,
    datagrams: Option<Datagrams>,
    mux: Option<Mux>,
    outbound: VecDeque<Transmit>,
    prepared: u64,
    applied: u64,
    pending_frames: VecDeque<Vec<u8>>,
    send_max_record_size: usize,
    shaper: Option<Shaper>,
    send_deadline: Option<Instant>,
    last_application: Option<Instant>,
    profile_policy: Option<ProfilePolicy>,
    reject_profile: bool,
    close_queued: bool,
    negotiated_features: u64,
    idle_timeout: Duration,
    last_receive: Instant,
}

impl Session {
    pub fn new_client(config: ClientConfig) -> Result<Self, SessionError> {
        Self::client_with_policy(config, None)
    }

    pub fn new_profiled_client(
        config: ClientConfig,
        policy: ProfilePolicy,
    ) -> Result<Self, SessionError> {
        Self::client_with_policy(config, Some(policy))
    }

    fn client_with_policy(
        config: ClientConfig,
        policy: Option<ProfilePolicy>,
    ) -> Result<Self, SessionError> {
        let params = SessionParams::parse(&config.params)?;
        let offered = params.profiles().unwrap_or_default();
        let profile = policy
            .as_ref()
            .map_or(ProfileId::NONE, ProfilePolicy::profile);
        if let Some(ty) = params.wrong_direction_client() {
            if ty == TYPE_PROFILE_SELECTED {
                return Err(ShapingError::ProfileDirection.into());
            }
            return Err(ParamsError::MalformedValue { ty }.into());
        }
        if offered.iter().any(|entry| entry.id != profile.get()) {
            return Err(ShapingError::ProfilePolicyMismatch.into());
        }
        Self::check_profile(policy.as_ref(), offered, profile.get())?;
        let idle_timeout = Duration::from_millis(u64::from(
            config.idle_timeout_ms.min(params.idle_timeout_ms()),
        ));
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
            peer_params: Vec::new(),
            client_eph: [0; 32],
            verified_client: None,
            traffic: None,
            send_cipher: None,
            recv_cipher: None,
            datagrams: None,
            mux: None,
            outbound: VecDeque::new(),
            prepared: 0,
            applied: 0,
            pending_frames: VecDeque::new(),
            send_max_record_size: 16_384,
            shaper: None,
            send_deadline: None,
            last_application: None,
            profile_policy: policy,
            reject_profile: false,
            close_queued: false,
            negotiated_features: 0,
            idle_timeout,
            last_receive: Instant::now(),
        };
        session.queue_client_hello()?;
        Ok(session)
    }

    pub fn new_server(config: ServerConfig) -> Self {
        Self::server_with_policy(config, None)
    }

    pub fn new_profiled_server(
        config: ServerConfig,
        policy: ProfilePolicy,
    ) -> Result<Self, SessionError> {
        let params = SessionParams::parse(&config.params)?;
        if params.wrong_direction_server().is_some() {
            return Err(ShapingError::ProfileDirection.into());
        }
        if params.get(TYPE_PROFILE_SELECTED).is_some()
            && params.profile_selected() != policy.profile().get()
        {
            return Err(ShapingError::ProfilePolicyMismatch.into());
        }
        Ok(Self::server_with_policy(config, Some(policy)))
    }

    fn server_with_policy(config: ServerConfig, policy: Option<ProfilePolicy>) -> Self {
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
            peer_params: Vec::new(),
            client_eph: [0; 32],
            verified_client: None,
            traffic: None,
            send_cipher: None,
            recv_cipher: None,
            datagrams: None,
            mux: None,
            outbound: VecDeque::new(),
            prepared: 0,
            applied: 0,
            pending_frames: VecDeque::new(),
            send_max_record_size: 16_384,
            shaper: None,
            send_deadline: None,
            last_application: None,
            profile_policy: policy,
            reject_profile: false,
            close_queued: false,
            negotiated_features: 0,
            idle_timeout,
            last_receive: Instant::now(),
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

    pub fn peer_params(&self) -> Option<SessionParams<'_>> {
        if !self.is_established() && self.state != SessionState::WaitAccept {
            return None;
        }
        SessionParams::parse(&self.peer_params).ok()
    }

    pub fn verified_client(&self) -> Option<&VerifiedClient> {
        self.verified_client.as_ref()
    }

    pub fn is_expired(&self, now: u64) -> bool {
        matches!(
            &self.verified_client,
            Some(VerifiedClient::Token { claims, .. }) if now >= claims.expiry
        )
    }

    pub fn idle_deadline(&self) -> Instant {
        self.last_receive + self.idle_timeout
    }

    pub fn is_idle(&self, now: Instant) -> bool {
        now >= self.idle_deadline()
    }

    pub fn enable_shaping(
        &mut self,
        shaping_config: ShapingConfig,
        seed: [u8; 32],
    ) -> Result<(), SessionError> {
        if !self.is_established()
            || self.shaper.is_some()
            || self.profile_policy.is_some()
            || !self.pending_frames.is_empty()
            || !self.outbound.is_empty()
            || shaping_config.profile != ProfileId::NONE
            || shaping_config.padding == PaddingMode::Shape
            || shaping_config.timing == TimingMode::Shape
        {
            return Err(ShapingError::ProfilePolicyMismatch.into());
        }
        self.install_shaping(shaping_config, seed)
    }

    fn install_shaping(
        &mut self,
        mut shaping_config: ShapingConfig,
        seed: [u8; 32],
    ) -> Result<(), SessionError> {
        shaping_config.max_record_size = shaping_config
            .max_record_size
            .min(u32::try_from(self.send_max_record_size).unwrap_or(u32::MAX));
        shaping_config.quantum =
            u32::from(shaping_config.quantum).min(shaping_config.max_record_size) as u16;
        self.shaper = Some(Shaper::new(shaping_config, seed)?);
        Ok(())
    }

    pub fn selected_profile(&self) -> Option<ProfileId> {
        self.is_established().then(|| {
            self.profile_policy
                .as_ref()
                .map_or(ProfileId::NONE, ProfilePolicy::profile)
        })
    }

    pub fn next_send_delay(&mut self) -> Option<Duration> {
        if self.is_closed() {
            return None;
        }
        let next_is_application = self.outbound.front().map_or_else(
            || !self.pending_frames.is_empty(),
            |record| record.ty() == Some(RecordType::APPLICATION),
        );
        if self.outbound.is_empty() && self.pending_frames.is_empty() {
            return None;
        }
        if self.close_queued || !self.is_established() || !next_is_application {
            return Some(Duration::ZERO);
        }
        let now = Instant::now();
        let Some(shaper) = self.shaper.as_mut() else {
            return Some(Duration::ZERO);
        };
        let start = if shaper.timing_mode() == TimingMode::Shape {
            self.last_application.unwrap_or(now)
        } else {
            now
        };
        let deadline = self
            .send_deadline
            .get_or_insert_with(|| start + shaper.next_delay());
        Some(deadline.saturating_duration_since(now))
    }

    pub fn cover_traffic(&mut self, now_ms: u64, idle: bool) -> Result<bool, SessionError> {
        if !matches!(
            self.state,
            SessionState::Established | SessionState::Draining
        ) {
            return Ok(false);
        }
        if !self.pending_frames.is_empty() || !self.outbound.is_empty() {
            return Ok(false);
        }
        let Some(shaper) = self.shaper.as_mut() else {
            return Ok(false);
        };
        if !shaper.cover_due(now_ms, idle) {
            return Ok(false);
        }
        let mut candidate = shaper.clone();
        let target = candidate.target_size(0)?.max(4);
        let body_size = target + AEAD_TAG_SIZE;
        let wire_size = 1 + varint::encoded_len(body_size as u64) + body_size;
        if !candidate.charge_cover(now_ms, wire_size) {
            return Ok(false);
        }
        candidate.note_size(target);
        let mut plaintext = Vec::new();
        pad_to(&mut plaintext, target)?;
        *shaper = candidate;
        self.queue_protected(RecordType::APPLICATION, plaintext)?;
        Ok(true)
    }

    pub fn poll_transmit(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        self.poll_transmit_job()?
            .map(Transmit::into_record)
            .transpose()
            .map_err(SessionError::Secure)
    }

    pub fn poll_transmit_job(&mut self) -> Result<Option<Transmit>, SessionError> {
        if self.is_closed() {
            return Ok(None);
        }
        if let Some(datagrams) = &mut self.datagrams {
            datagrams.expire_previous(Instant::now());
        }
        if self.next_send_delay().is_some_and(|delay| !delay.is_zero()) {
            return Ok(None);
        }
        if self.outbound.is_empty() {
            self.flush_one_record()?;
        }
        if let Some(record) = self.outbound.pop_front() {
            if record.ty() == Some(RecordType::KEY_UPDATE)
                && let Some(datagrams) = &mut self.datagrams
            {
                datagrams.note_transmitted_update();
            }
            if record.ty() == Some(RecordType::APPLICATION) {
                self.last_application = Some(Instant::now());
                self.send_deadline = None;
                if let Some(send_shaper) = self.shaper.as_mut() {
                    send_shaper.note_sent();
                }
            }
            return Ok(Some(record));
        }
        if self.state == SessionState::Closing {
            self.state = SessionState::Closed;
            self.clear_all_secrets();
        }
        Ok(None)
    }

    pub fn receive(&mut self, input: &[u8]) -> Result<Vec<SessionEvent>, SessionError> {
        if self.prepared != self.applied {
            return Err(SessionError::OutOfOrder);
        }
        let mut events = Vec::new();
        for record in records(input) {
            let record = record?;
            self.receive_record(record, &mut events)?;
            if self.state == SessionState::Closed {
                break;
            }
        }
        Ok(events)
    }

    fn queue_plaintext(&mut self, ty: RecordType, body: &[u8]) -> Result<(), SessionError> {
        let mut record = Vec::new();
        record.push(ty.to_u8());
        varint::encode_into(body.len() as u64, &mut record)?;
        record.extend_from_slice(body);
        self.outbound.push_back(Transmit::Ready(record));
        Ok(())
    }

    fn queue_protected(&mut self, ty: RecordType, plaintext: Vec<u8>) -> Result<(), SessionError> {
        if ty == RecordType::APPLICATION
            && self
                .send_cipher
                .as_ref()
                .is_some_and(RecordCipher::needs_key_update)
        {
            self.queue_key_update()?;
        }
        let cipher = self
            .send_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?;
        let job = cipher.prepare_seal(ty, plaintext)?;
        self.outbound.push_back(Transmit::Seal(job));
        Ok(())
    }

    fn queue_frame(&mut self, frame: Frame<'_>) -> Result<(), SessionError> {
        if !self.is_established() {
            return Err(SessionError::WrongState { state: self.state });
        }
        let mut encoded = Vec::new();
        frame.encode(&mut encoded)?;
        let budget = self.frame_budget();
        if encoded.len() > budget {
            return Err(SessionError::FrameTooLarge {
                size: encoded.len(),
                limit: budget,
            });
        }
        if matches!(frame, Frame::ConnectionClose { .. }) {
            self.close_queued = true;
        }
        self.pending_frames.push_back(encoded);
        Ok(())
    }

    fn frame_budget(&self) -> usize {
        self.shaper
            .as_ref()
            .map_or(self.send_max_record_size, Shaper::max_record_size)
    }

    fn data_frame_budget(&self) -> usize {
        self.shaper
            .as_ref()
            .map_or(self.send_max_record_size, Shaper::data_frame_limit)
    }

    fn flush_frames(&mut self) -> Result<(), SessionError> {
        while !self.pending_frames.is_empty() {
            self.flush_one_record()?;
        }
        Ok(())
    }

    fn flush_one_record(&mut self) -> Result<(), SessionError> {
        let budget = self.frame_budget();
        let target = self.shaper.as_ref().map_or(budget, Shaper::split_target);
        let mut plaintext = Vec::new();
        while let Some(frame) = self.pending_frames.front() {
            let remaining = target.saturating_sub(plaintext.len());
            if frame.len() <= remaining {
                if plaintext.is_empty() {
                    plaintext = self.pending_frames.pop_front().unwrap_or_default();
                } else {
                    plaintext.extend_from_slice(frame);
                    self.pending_frames.pop_front();
                }
                continue;
            }
            if let Some(Frame::Data {
                stream_id,
                fin,
                payload,
            }) = frames(frame).next().transpose()?
            {
                let take = data_budget(stream_id, remaining);
                if take != 0 && take < payload.len() {
                    Frame::Data {
                        stream_id,
                        fin: false,
                        payload: &payload[..take],
                    }
                    .encode(&mut plaintext)?;
                    let mut tail = Vec::new();
                    Frame::Data {
                        stream_id,
                        fin,
                        payload: &payload[take..],
                    }
                    .encode(&mut tail)?;
                    self.pending_frames.pop_front();
                    self.pending_frames.push_front(tail);
                    break;
                }
            }
            if plaintext.is_empty() {
                plaintext.extend_from_slice(frame);
                self.pending_frames.pop_front();
            }
            break;
        }
        if !plaintext.is_empty() {
            if let Some(shaper) = self.shaper.as_mut() {
                shaper.pad(&mut plaintext)?;
            }
            self.queue_protected(RecordType::APPLICATION, plaintext)?;
        }
        Ok(())
    }

    fn mux_mut(&mut self) -> Result<&mut Mux, SessionError> {
        if !self.is_established() {
            return Err(SessionError::WrongState { state: self.state });
        }
        self.mux
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })
    }

    fn note_receive(&mut self) {
        self.last_receive = Instant::now();
    }

    pub(super) fn clear_client_secrets(&mut self) {
        if let Some(mut client) = self.client.take() {
            zero_bytes(&mut client.client_eph_private);
            if let ClientAuth::Token {
                mut token,
                mut signing_key,
            } = client.auth
            {
                zero_bytes(&mut token);
                zero_bytes(&mut signing_key);
            }
        }
    }

    pub(super) fn clear_server_secrets(&mut self) {
        if let Some(mut server) = self.server.take() {
            zero_bytes(&mut server.identity_private);
            zero_bytes(&mut server.token_private_key);
            zero_bytes(&mut server.server_eph_private);
            if let Some(mut retry) = server.retry.take() {
                zero_bytes(&mut retry.secret);
            }
        }
    }

    pub(super) fn clear_traffic_secrets(&mut self) {
        if let Some(mut traffic) = self.traffic.take() {
            zero_bytes(&mut traffic.c2s);
            zero_bytes(&mut traffic.s2c);
        }
        self.ch_body.clear();
        self.sh_body.clear();
    }

    pub(super) fn clear_all_secrets(&mut self) {
        self.clear_client_secrets();
        self.clear_server_secrets();
        self.clear_traffic_secrets();
        self.send_cipher = None;
        self.recv_cipher = None;
        self.datagrams = None;
    }

    pub(super) fn fail_closed(&mut self) {
        self.state = SessionState::Closed;
        self.outbound.clear();
        self.pending_frames.clear();
        self.clear_all_secrets();
    }
}

fn zero_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(bytes);
}

fn data_budget(stream_id: u64, frame_budget: usize) -> usize {
    let available = frame_budget.saturating_sub(2 + varint::encoded_len(stream_id));
    [1, 2, 4, 8]
        .into_iter()
        .filter_map(|width| available.checked_sub(width))
        .find(|&length| length + varint::encoded_len(length as u64) <= available)
        .unwrap_or(0)
}

fn peer_mux_limits(params: &SessionParams<'_>) -> MuxLimits {
    MuxLimits::new(
        params.initial_max_streams_bidi(),
        params.initial_max_streams_uni(),
        params.initial_max_data(),
        params.initial_max_stream_data(),
    )
}
