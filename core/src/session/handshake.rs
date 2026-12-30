use std::time::Duration;

use crate::time::Instant;

use super::ClientAuth;
use crate::auth::{RetryPolicy, ServerAuthConfig};
use crate::camouflage::{ProfileId, ProfilePolicy, ShapingError, select_profile};
use crate::crypto::retry::issue_retry_cookie;
use crate::crypto::{
    CryptoError, auth_key, constant_time_eq, derive_traffic_secrets, ed25519_public, ed25519_sign,
    ed25519_verify, encrypt_client_auth, retry_signed_data, server_hello_signed_data, sha256,
    token_auth_signed_data, transcript_hash, verify_data, x25519_public, x25519_shared,
};
use crate::error::ErrorCode;
use crate::frame::{Frame, frames};
use crate::handshake::{AuthMethod, ClientHello, Retry, ServerHello};
use crate::mux::{Mux, MuxError, MuxLimits, Role};
use crate::params::{FEATURE_STREAM_PRIORITY, Profile, SessionParams, TYPE_PROFILE_SELECTED};
use crate::record::{Record, RecordType};
use crate::secure::{OpenedRecord, RecordCipher};
use crate::varint;

use super::{Session, SessionError, SessionEvent, SessionState, peer_mux_limits};

impl Session {
    pub(super) fn check_profile(
        policy: Option<&ProfilePolicy>,
        offered: &[Profile],
        selected: u8,
    ) -> Result<(), ShapingError> {
        let required = policy.map_or(ProfileId::NONE, ProfilePolicy::profile);
        select_profile(offered, selected, Some(required))?;
        Ok(())
    }

    pub fn retry(
        &mut self,
        fresh_nonce: [u8; 32],
        fresh_eph_private: [u8; 32],
    ) -> Result<(), SessionError> {
        if self.role != Role::Client || self.state != SessionState::WaitServerHello {
            return Err(SessionError::WrongState { state: self.state });
        }
        if self.retry_nonce == [0; 32] {
            return Err(SessionError::NoRetryPending);
        }
        let client = self.client.as_mut().ok_or(SessionError::WrongRole)?;
        if fresh_nonce == client.client_nonce || fresh_eph_private == client.client_eph_private {
            return Err(CryptoError::InvalidKey.into());
        }
        client.client_nonce = fresh_nonce;
        client.client_eph_private = fresh_eph_private;
        self.outbound.clear();
        self.queue_client_hello()?;
        self.retry_nonce = [0; 32];
        self.retry_cookie.clear();
        Ok(())
    }

    pub fn send_retry(&mut self, retry_nonce: [u8; 32]) -> Result<(), SessionError> {
        if self.role != Role::Server || self.state != SessionState::WaitClientHello {
            return Err(SessionError::WrongState { state: self.state });
        }
        let server = self.server.clone().ok_or(SessionError::WrongRole)?;
        let settings = server
            .retry
            .as_ref()
            .ok_or(SessionError::RetryNotConfigured)?;
        let cookie = issue_retry_cookie(
            &settings.secret,
            &settings.address,
            &retry_nonce,
            server.now,
        )?;
        let mut retry = Retry {
            retry_nonce,
            cookie: &cookie,
            server_sig: [0; 64],
        };
        retry.server_sig = ed25519_sign(
            &server.identity_private,
            &retry_signed_data(&retry_nonce, &cookie),
        );
        let mut body = Vec::new();
        retry.encode(&mut body)?;
        self.queue_plaintext(RecordType::RETRY, &body)
    }

    pub fn accept_client(&mut self) -> Result<(), SessionError> {
        let server = self.server.clone().ok_or(SessionError::WrongRole)?;
        self.accept_client_with(&server.params, server.mux_limits)
    }

    pub fn accept_client_with(
        &mut self,
        server_params: &[u8],
        mux_limits: MuxLimits,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::WaitAccept {
            return Err(SessionError::WrongState { state: self.state });
        }
        let server = self.server.clone().ok_or(SessionError::WrongRole)?;
        let peer_params = self.peer_params.clone();
        let peer = SessionParams::parse(&peer_params)?;
        let mut local = SessionParams::parse(server_params)?;
        let profile = self
            .profile_policy
            .as_ref()
            .map_or(ProfileId::NONE, ProfilePolicy::profile);
        if local.wrong_direction_server().is_some() {
            return Err(ShapingError::ProfileDirection.into());
        }
        if local.get(TYPE_PROFILE_SELECTED).is_some() && local.profile_selected() != profile.get() {
            return Err(ShapingError::ProfilePolicyMismatch.into());
        }
        let server_eph = x25519_public(&server.server_eph_private);
        let shared = x25519_shared(&server.server_eph_private, &self.client_eph)?;
        let mut selected = Vec::new();
        if profile != ProfileId::NONE {
            local.set_profile_selected(profile.get());
        }
        let params =
            if profile != ProfileId::NONE || local.feature_bits() & !peer.feature_bits() != 0 {
                local.retain_features(peer.feature_bits());
                local.encode(&mut selected)?;
                &selected[..]
            } else {
                server_params
            };
        let sh_body = self.queue_server_hello(ErrorCode::NONE, server_eph, params)?;
        let transcript = transcript_hash(&self.ch_body, &sh_body);
        let traffic = derive_traffic_secrets(&transcript, &shared)?;

        self.mux = Some(Mux::new(Role::Server, mux_limits, peer_mux_limits(&peer)));
        self.send_max_record_size = peer.max_record_size() as usize;
        self.negotiated_features = local.feature_bits() & peer.feature_bits();
        self.idle_timeout = self
            .idle_timeout
            .min(Duration::from_millis(u64::from(local.idle_timeout_ms())));
        self.transcript = transcript;
        self.traffic = Some(traffic);
        self.sh_body = sh_body;
        self.send_cipher = Some(RecordCipher::new(traffic.s2c)?);
        self.recv_cipher = Some(RecordCipher::new(traffic.c2s)?);
        self.configure_datagrams(&local, &peer)?;
        if let Some(policy) = &self.profile_policy {
            self.install_shaping(policy.shaping().clone(), policy.seed())?;
        }
        let own_finished = verify_data(&traffic.s2c, &transcript)?;
        self.queue_protected(RecordType::FINISHED, own_finished.to_vec())?;
        self.clear_server_secrets();
        self.state = SessionState::WaitFinished;
        Ok(())
    }

    pub fn reject_client(&mut self, code: ErrorCode) -> Result<(), SessionError> {
        if self.state != SessionState::WaitAccept {
            return Err(SessionError::WrongState { state: self.state });
        }
        if code == ErrorCode::NONE {
            return Err(SessionError::InvalidRejectCode);
        }
        self.queue_server_hello(code, [0; 32], &[])?;
        self.clear_server_secrets();
        self.state = SessionState::Closing;
        Ok(())
    }

    pub(super) fn receive_record(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        match self.state {
            SessionState::WaitClientHello => self.receive_client_hello(record, events),
            SessionState::WaitAccept => self.receive_before_accept(record, events),
            SessionState::WaitServerHello => self.receive_server_hello(record, events),
            SessionState::WaitFinished => self.receive_finished(record, events),
            SessionState::Established | SessionState::Draining => {
                self.receive_protected(record, events)?;
                self.note_receive();
                Ok(())
            }
            SessionState::Closing | SessionState::Closed => Ok(()),
        }
    }

    fn receive_before_accept(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        if record.ty() != RecordType::HANDSHAKE_CLOSE {
            return Err(SessionError::UnexpectedRecordType(record.ty().to_u8()));
        }
        let close = crate::handshake::HandshakeClose::parse(record.body())?;
        events.push(SessionEvent::HandshakeFailed { code: close.code });
        self.fail_closed();
        Ok(())
    }

    fn receive_client_hello(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        if record.ty() == RecordType::HANDSHAKE_CLOSE {
            let close = crate::handshake::HandshakeClose::parse(record.body())?;
            events.push(SessionEvent::HandshakeFailed { code: close.code });
            self.fail_closed();
            return Ok(());
        }
        if record.ty() != RecordType::CLIENT_HELLO {
            return Err(SessionError::UnexpectedRecordType(record.ty().to_u8()));
        }
        let hello = ClientHello::parse(record.body())?;
        let server = self.server.clone().ok_or(SessionError::WrongRole)?;
        if server.retry.is_some() && hello.cookie.is_empty() && hello.retry_nonce == [0; 32] {
            events.push(SessionEvent::RetryRequired);
            return Ok(());
        }
        let peer = SessionParams::parse(hello.params)?;
        self.ch_body = record.body().to_vec();
        self.peer_params = hello.params.to_vec();
        self.client_eph = hello.client_eph;

        if hello.version_min > server.version || hello.version_max < server.version {
            self.queue_server_hello(ErrorCode::VERSION_NEGOTIATION_FAILED, [0; 32], &[])?;
            self.clear_server_secrets();
            self.state = SessionState::Closing;
            events.push(SessionEvent::HandshakeFailed {
                code: ErrorCode::VERSION_NEGOTIATION_FAILED,
            });
            return Ok(());
        }
        if hello.cipher_suite != server.cipher_suite {
            self.queue_server_hello(ErrorCode::UNSUPPORTED, [0; 32], &[])?;
            self.clear_server_secrets();
            self.state = SessionState::Closing;
            events.push(SessionEvent::HandshakeFailed {
                code: ErrorCode::UNSUPPORTED,
            });
            return Ok(());
        }

        let auth_result = {
            let retry = server.retry.as_ref().map(|retry| RetryPolicy {
                secret: &retry.secret,
                address: &retry.address,
                max_age: retry.max_age,
            });
            ServerAuthConfig {
                identity_key: ed25519_public(&server.identity_private),
                token_verify_key: server.token_verify_key,
                token_private_key: server.token_private_key,
                audience: &server.audience,
                now: server.now,
                allow_anonymous: server.allow_anonymous,
                retry,
            }
            .verify(&hello)
        };
        let verified_client = match auth_result {
            Ok(verified_client) => verified_client,
            Err(error) => {
                let code = error.code();
                self.queue_server_hello(code, [0; 32], &[])?;
                self.clear_server_secrets();
                self.state = SessionState::Closing;
                events.push(SessionEvent::HandshakeFailed { code });
                return Ok(());
            }
        };

        let profile = self
            .profile_policy
            .as_ref()
            .map_or(ProfileId::NONE, ProfilePolicy::profile);
        if let Some(ty) = peer.wrong_direction_client() {
            let code = if ty == TYPE_PROFILE_SELECTED {
                ErrorCode::UNSUPPORTED
            } else {
                ErrorCode::PROTOCOL
            };
            self.queue_server_hello(code, [0; 32], &[])?;
            self.clear_server_secrets();
            self.state = SessionState::Closing;
            events.push(SessionEvent::HandshakeFailed { code });
            return Ok(());
        }
        if Self::check_profile(
            self.profile_policy.as_ref(),
            peer.profiles().unwrap_or_default(),
            profile.get(),
        )
        .is_err()
        {
            self.queue_server_hello(ErrorCode::UNSUPPORTED, [0; 32], &[])?;
            self.clear_server_secrets();
            self.state = SessionState::Closing;
            events.push(SessionEvent::HandshakeFailed {
                code: ErrorCode::UNSUPPORTED,
            });
            return Ok(());
        }
        self.verified_client = Some(verified_client);
        self.state = SessionState::WaitAccept;
        events.push(SessionEvent::ClientAuthenticated);
        Ok(())
    }

    fn receive_server_hello(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        match record.ty() {
            RecordType::RETRY => {
                let retry = Retry::parse(record.body())?;
                let client = self.client.as_ref().ok_or(SessionError::WrongRole)?;
                if ed25519_verify(
                    &client.server_identity,
                    &retry_signed_data(&retry.retry_nonce, retry.cookie),
                    &retry.server_sig,
                )
                .is_err()
                {
                    self.fail_closed();
                    return Err(SessionError::ServerSignature);
                }
                self.retry_nonce = retry.retry_nonce;
                self.retry_cookie = retry.cookie.to_vec();
                events.push(SessionEvent::Retry {
                    retry_nonce: retry.retry_nonce,
                    cookie: retry.cookie.to_vec(),
                });
                Ok(())
            }
            RecordType::SERVER_HELLO => {
                let hello = ServerHello::parse(record.body())?;
                let client = self.client.clone().ok_or(SessionError::WrongRole)?;
                let sh_prefix = hello.prefix()?;
                if ed25519_verify(
                    &client.server_identity,
                    &server_hello_signed_data(&self.ch_body, &sh_prefix),
                    &hello.server_sig,
                )
                .is_err()
                {
                    self.fail_closed();
                    return Err(SessionError::ServerSignature);
                }
                if hello.status != ErrorCode::NONE {
                    events.push(SessionEvent::HandshakeFailed { code: hello.status });
                    self.fail_closed();
                    return Ok(());
                }
                if hello.version < client.version_min || hello.version > client.version_max {
                    self.fail_closed();
                    return Err(SessionError::VersionMismatch);
                }
                if hello.cipher_suite != client.cipher_suite {
                    self.fail_closed();
                    return Err(SessionError::CipherSuiteMismatch);
                }
                let peer = SessionParams::parse(hello.params)?;
                let local = SessionParams::parse(&client.params)?;
                self.reject_profile = peer.wrong_direction_server().is_some()
                    || Self::check_profile(
                        self.profile_policy.as_ref(),
                        local.profiles().unwrap_or_default(),
                        peer.profile_selected(),
                    )
                    .is_err();
                if peer.feature_bits() & !local.feature_bits() != 0 {
                    self.fail_closed();
                    return Err(SessionError::UnofferedFeatures);
                }
                let peer_limits = peer_mux_limits(&peer);
                let peer_max_record_size = peer.max_record_size() as usize;
                let shared = match x25519_shared(&client.client_eph_private, &hello.server_eph) {
                    Ok(shared) => shared,
                    Err(error) => {
                        self.fail_closed();
                        return Err(error.into());
                    }
                };
                let transcript = transcript_hash(&self.ch_body, record.body());
                let traffic = derive_traffic_secrets(&transcript, &shared)?;

                self.mux = Some(Mux::new(Role::Client, client.mux_limits, peer_limits));
                self.send_max_record_size = peer_max_record_size;
                self.negotiated_features = local.feature_bits() & peer.feature_bits();
                self.transcript = transcript;
                self.traffic = Some(traffic);
                self.sh_body = record.body().to_vec();
                self.peer_params = hello.params.to_vec();
                self.send_cipher = Some(RecordCipher::new(traffic.c2s)?);
                self.recv_cipher = Some(RecordCipher::new(traffic.s2c)?);
                self.configure_datagrams(&local, &peer)?;
                if !self.reject_profile
                    && let Some(policy) = &self.profile_policy
                {
                    self.install_shaping(policy.shaping().clone(), policy.seed())?;
                }
                self.clear_client_secrets();
                self.state = SessionState::WaitFinished;
                Ok(())
            }
            RecordType::HANDSHAKE_CLOSE => {
                let close = crate::handshake::HandshakeClose::parse(record.body())?;
                events.push(SessionEvent::HandshakeFailed { code: close.code });
                self.fail_closed();
                Ok(())
            }
            ty => Err(SessionError::UnexpectedRecordType(ty.to_u8())),
        }
    }

    fn receive_finished(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        let traffic = self
            .traffic
            .ok_or(SessionError::WrongState { state: self.state })?;
        let opened = match self
            .recv_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?
            .open(record)
        {
            Ok(opened) => opened,
            Err(error) => {
                self.fail_closed();
                return Err(error.into());
            }
        };
        match opened {
            OpenedRecord::Payload { ty, plaintext } if ty == RecordType::FINISHED => {
                let peer_secret = match self.role {
                    Role::Client => &traffic.s2c,
                    Role::Server => &traffic.c2s,
                };
                let expected = verify_data(peer_secret, &self.transcript)?;
                if !constant_time_eq(&expected, &plaintext) {
                    self.fail_closed();
                    return Err(SessionError::InvalidFinished);
                }
                if self.role == Role::Client {
                    let own_finished = verify_data(&traffic.c2s, &self.transcript)?;
                    self.queue_protected(RecordType::FINISHED, own_finished.to_vec())?;
                }
                let peer = SessionParams::parse(&self.peer_params)?;
                self.idle_timeout = self
                    .idle_timeout
                    .min(Duration::from_millis(u64::from(peer.idle_timeout_ms())));
                self.clear_traffic_secrets();
                self.state = SessionState::Established;
                self.note_receive();
                if self.reject_profile {
                    self.close(ErrorCode::UNSUPPORTED, &[])?;
                    events.push(SessionEvent::HandshakeFailed {
                        code: ErrorCode::UNSUPPORTED,
                    });
                    return Ok(());
                }
                events.push(SessionEvent::HandshakeComplete);
                Ok(())
            }
            OpenedRecord::Payload { ty, .. } => {
                self.fail_closed();
                Err(SessionError::UnexpectedRecordType(ty.to_u8()))
            }
            OpenedRecord::KeyUpdate { .. } => {
                self.fail_closed();
                Err(SessionError::UnexpectedRecordType(
                    RecordType::KEY_UPDATE.to_u8(),
                ))
            }
        }
    }

    fn receive_protected(
        &mut self,
        record: Record<'_>,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        let opened = match self
            .recv_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?
            .open(record)
        {
            Ok(opened) => opened,
            Err(error) => {
                self.fail_closed();
                return Err(error.into());
            }
        };
        match opened {
            OpenedRecord::Payload { ty, plaintext } => {
                self.receive_application(ty, &plaintext, events)
            }
            OpenedRecord::KeyUpdate { generation } => self.receive_key_update(generation, events),
        }
    }

    pub(super) fn receive_application(
        &mut self,
        ty: RecordType,
        plaintext: &[u8],
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        if !ty.is_application() {
            return Err(SessionError::UnexpectedRecordType(ty.to_u8()));
        }
        for frame in frames(plaintext) {
            let frame = frame?;
            if matches!(frame, Frame::StreamPriority { .. })
                && self.negotiated_features & FEATURE_STREAM_PRIORITY == 0
            {
                return Err(SessionError::Mux(MuxError::Protocol));
            }
            let event = self
                .mux
                .as_mut()
                .ok_or(SessionError::WrongState { state: self.state })?
                .receive_frame(frame)
                .map(SessionEvent::from_mux)?;
            match &event {
                SessionEvent::ConnectionClose { .. } => {
                    self.fail_closed();
                }
                SessionEvent::StreamReset { stream_id, .. } => {
                    self.retire_datagram_stream(*stream_id);
                }
                SessionEvent::StreamData {
                    stream_id,
                    fin: true,
                    ..
                } => {
                    self.retire_finished_datagram_stream(*stream_id);
                }
                SessionEvent::GoAway { .. } if self.state == SessionState::Established => {
                    self.state = SessionState::Draining;
                }
                _ => {}
            }
            events.push(event);
        }
        Ok(())
    }

    pub(super) fn receive_key_update(
        &mut self,
        generation: u32,
        events: &mut Vec<SessionEvent>,
    ) -> Result<(), SessionError> {
        if let Some(datagrams) = &mut self.datagrams {
            datagrams.advance_receive(Instant::now())?;
        }
        events.push(SessionEvent::KeyUpdate { generation });
        Ok(())
    }

    pub(super) fn queue_client_hello(&mut self) -> Result<(), SessionError> {
        let client = self.client.clone().ok_or(SessionError::WrongRole)?;
        let retry_cookie = self.retry_cookie.clone();
        let client_eph = x25519_public(&client.client_eph_private);
        let server_key_id = sha256(&client.server_identity);
        let auth_method = match client.auth {
            ClientAuth::None => AuthMethod::None,
            ClientAuth::Token { .. } => AuthMethod::Token,
        };
        let mut hello = ClientHello {
            version_min: client.version_min,
            version_max: client.version_max,
            cipher_suite: client.cipher_suite,
            client_nonce: client.client_nonce,
            client_eph,
            server_key_id,
            auth_method,
            retry_nonce: self.retry_nonce,
            cookie: &retry_cookie,
            params: &client.params,
            auth_ct: &[],
        };
        let prefix = hello.prefix()?;
        let auth_ct = match &client.auth {
            ClientAuth::None => Vec::new(),
            ClientAuth::Token { token, signing_key } => {
                let shared = x25519_shared(&client.client_eph_private, &client.server_token_key)?;
                let key = auth_key(&shared, &client.client_nonce, &server_key_id)?;
                let client_public = ed25519_public(signing_key);
                let signature = ed25519_sign(
                    signing_key,
                    &token_auth_signed_data(token, &client_public, &prefix),
                );
                let mut payload = Vec::new();
                varint::encode_into(token.len() as u64, &mut payload)?;
                payload.extend_from_slice(token);
                payload.extend_from_slice(&client_public);
                payload.extend_from_slice(&signature);
                encrypt_client_auth(&key, &prefix, &payload)?
            }
        };
        hello.auth_ct = &auth_ct;
        let mut body = Vec::new();
        hello.encode(&mut body)?;
        self.ch_body = body.clone();
        self.queue_plaintext(RecordType::CLIENT_HELLO, &body)
    }

    fn queue_server_hello(
        &mut self,
        status: ErrorCode,
        server_eph: [u8; 32],
        params: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        let server = self.server.clone().ok_or(SessionError::WrongRole)?;
        let mut hello = ServerHello {
            version: server.version,
            cipher_suite: server.cipher_suite,
            server_nonce: server.server_nonce,
            server_eph,
            status,
            params,
            server_sig: [0; 64],
        };
        let sh_prefix = hello.prefix()?;
        hello.server_sig = ed25519_sign(
            &server.identity_private,
            &server_hello_signed_data(&self.ch_body, &sh_prefix),
        );
        let mut body = Vec::new();
        hello.encode(&mut body)?;
        self.queue_plaintext(RecordType::SERVER_HELLO, &body)?;
        Ok(body)
    }
}
