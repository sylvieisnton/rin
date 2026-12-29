// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

mod driver;
mod stream;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use btls::rand::rand_bytes;
use rin_core::crypto::ed25519_public;
use rin_core::params::{DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_RECORD_SIZE, Param, SessionParams};
use rin_core::{
    AuthMethod, AuthMethodParam, ErrorCode, MuxLimits, ProfilePolicy, RecordLimits, RetrySettings,
    ServerConfig, Session, SessionEvent,
};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::admission::Admission;
use crate::carrier::{CarrierReceiver, CarrierSender};
use crate::config::Config;
use crate::credentials::Credentials;
use crate::discovery::unix_time;
use crate::error::ServerError;

use driver::Driver;

const SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PROTOCOL_VERSION: u16 = 0x0100;
const CIPHER_SUITE: u16 = 1;
const BULK_RECORD_SIZE: u32 = 65_536;
const RECEIVE_WINDOW: u64 = 1 << 20;
const STREAM_RECEIVE_WINDOW: u64 = 1 << 18;
const MAX_STREAMS_BIDI: u64 = 100;

pub(crate) struct Acceptor {
    identity_key: [u8; 32],
    token_key: [u8; 32],
    token_verify_key: [u8; 32],
    audience: String,
    allow_anonymous: bool,
    cover_interval_ms: u32,
    admission: Arc<Admission>,
}

impl Acceptor {
    pub(crate) fn new(
        config: &Config,
        credentials: &Credentials,
        admission: Arc<Admission>,
    ) -> Self {
        Self {
            identity_key: *credentials.identity_key(),
            token_key: *credentials.token_key(),
            token_verify_key: ed25519_public(credentials.token_signing_key()),
            audience: config.audience.clone(),
            allow_anonymous: config.allow_anonymous,
            cover_interval_ms: config.shaping.cover_interval_ms,
            admission,
        }
    }

    pub(crate) async fn serve(
        &self,
        sender: CarrierSender,
        mut receiver: CarrierReceiver,
        profile: Option<ProfilePolicy>,
        address: IpAddr,
        shutdown: watch::Receiver<bool>,
    ) {
        let (max_record_size, cover_interval_ms) = match profile {
            Some(_) => (DEFAULT_MAX_RECORD_SIZE, self.cover_interval_ms),
            None => (BULK_RECORD_SIZE, 0),
        };
        let guard = self.admission.begin_handshake(address);
        let handshake = async {
            receiver.set_limits(RecordLimits::new(max_record_size)?);
            let mut session = self.session(max_record_size, guard.retry(), profile)?;
            self.handshake(&mut session, &sender, &mut receiver).await?;
            Ok::<_, ServerError>(session)
        };
        let result = timeout(SESSION_HANDSHAKE_TIMEOUT, handshake)
            .await
            .unwrap_or(Err(ServerError::HandshakeTimeout));
        drop(guard);

        let session = match result {
            Ok(session) => session,
            Err(error) => {
                let framing_error = match error {
                    ServerError::Carrier(framing_error) => Some(framing_error),
                    _ => None,
                };
                let _ = sender.close(framing_error).await;
                receiver.drain().await;
                return;
            }
        };
        let driver = Driver::new(session, sender, receiver, cover_interval_ms, shutdown);
        if let Err(error) = driver.run().await {
            eprintln!("rin-server: session ended: {error}");
        }
    }

    fn session(
        &self,
        max_record_size: u32,
        retry: Option<RetrySettings>,
        profile: Option<ProfilePolicy>,
    ) -> Result<Session, ServerError> {
        let now = unix_time()?;
        let config = ServerConfig {
            identity_private: self.identity_key,
            token_private_key: self.token_key,
            token_verify_key: self.token_verify_key,
            audience: self.audience.clone(),
            allow_anonymous: self.allow_anonymous,
            retry,
            server_nonce: random()?,
            server_eph_private: random()?,
            params: self.params(max_record_size, now)?,
            version: PROTOCOL_VERSION,
            cipher_suite: CIPHER_SUITE,
            mux_limits: MuxLimits::new(MAX_STREAMS_BIDI, 0, RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW),
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            now,
        };
        Ok(match profile {
            Some(profile) => Session::new_profiled_server(config, profile)?,
            None => Session::new_server(config),
        })
    }

    fn params(&self, max_record_size: u32, now: u64) -> Result<Vec<u8>, ServerError> {
        let mut params = SessionParams::new();
        params.push(Param::MaxRecordSize(max_record_size));
        params.push(Param::InitialMaxData(RECEIVE_WINDOW));
        params.push(Param::InitMaxStrData(STREAM_RECEIVE_WINDOW));
        params.push(Param::InitMaxStr2(MAX_STREAMS_BIDI));
        params.push(Param::InitMaxStr1(0));
        params.push(Param::IdleTimeoutMs(DEFAULT_IDLE_TIMEOUT_MS));
        params.push(Param::FeatureBits(0));
        params.push(Param::AuthMethod(AuthMethodParam {
            method: AuthMethod::Token.to_u8(),
            required: !self.allow_anonymous,
        }));
        if self.allow_anonymous {
            params.push(Param::AuthMethod(AuthMethodParam {
                method: AuthMethod::None.to_u8(),
                required: false,
            }));
        }
        params.push(Param::ServerTime(now));
        let mut encoded = Vec::new();
        params
            .encode(&mut encoded)
            .map_err(|_| ServerError::ParamsEncoding)?;
        Ok(encoded)
    }

    async fn handshake(
        &self,
        session: &mut Session,
        sender: &CarrierSender,
        receiver: &mut CarrierReceiver,
    ) -> Result<(), ServerError> {
        let mut retried = false;
        while !session.is_established() {
            if session.is_closed() {
                return Err(ServerError::HandshakeRejected);
            }
            let record = receiver
                .receive()
                .await?
                .ok_or(ServerError::CarrierClosed)?;
            for event in session.receive(&record)? {
                match event {
                    SessionEvent::RetryRequired if !retried => {
                        retried = true;
                        session.send_retry(random()?)?;
                    }
                    SessionEvent::RetryRequired => return Err(ServerError::HandshakeRejected),
                    SessionEvent::ClientAuthenticated => self.accept(session)?,
                    _ => {}
                }
            }
            while let Some(record) = session.poll_transmit()? {
                sender.send(record).await?;
            }
        }
        Ok(())
    }

    fn accept(&self, session: &mut Session) -> Result<(), ServerError> {
        let revoked = session
            .verified_client()
            .is_some_and(|client| self.admission.is_revoked(client));
        if revoked {
            session.reject_client(ErrorCode::AUTHENTICATION_FAILED)?;
        } else {
            session.accept_client()?;
        }
        Ok(())
    }
}

fn random() -> Result<[u8; 32], ServerError> {
    let mut bytes = [0; 32];
    rand_bytes(&mut bytes).map_err(ServerError::Random)?;
    Ok(bytes)
}
