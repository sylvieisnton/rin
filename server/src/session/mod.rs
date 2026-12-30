// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

mod datagram;
mod driver;
mod stream;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use btls::rand::rand_bytes;
use rin_core::crypto::ed25519_public;
use rin_core::params::{DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_RECORD_SIZE, Param, SessionParams};
use rin_core::{
    AuthMethod, AuthMethodParam, CarrierError, ErrorCode, MuxLimits, ProfileId, ProfilePolicy,
    RecordLimits, RetrySettings, ServerConfig, Session, SessionEvent,
};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::admission::Admission;
use crate::carrier::{CarrierReceiver, CarrierSender, DatagramLink};
use crate::config::Config;
use crate::credentials::Credentials;
use crate::discovery::unix_time;
use crate::error::ServerError;
use crate::gateway::Gateway;
use crate::policy::Access;
use crate::services::{Context, Network, Offer};

use datagram::Carrier;
use driver::Driver;
use stream::Streams;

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
    network: Arc<Network>,
    gateway: Option<Arc<Gateway>>,
}

impl Acceptor {
    pub(crate) fn new(
        config: &Config,
        credentials: &Credentials,
        admission: Arc<Admission>,
        gateway: Option<Arc<Gateway>>,
    ) -> Self {
        Self {
            identity_key: *credentials.identity_key(),
            token_key: *credentials.token_key(),
            token_verify_key: ed25519_public(credentials.token_signing_key()),
            audience: config.audience.clone(),
            allow_anonymous: config.allow_anonymous,
            cover_interval_ms: config.shaping.cover_interval_ms,
            admission,
            network: Arc::new(Network::new(config.allowed_destinations.clone())),
            gateway,
        }
    }

    pub(crate) async fn serve(
        &self,
        sender: CarrierSender,
        mut receiver: CarrierReceiver,
        profile: Option<ProfilePolicy>,
        address: IpAddr,
        shutdown: watch::Receiver<bool>,
        link: Option<DatagramLink>,
    ) {
        let (max_record_size, cover_interval_ms) = match profile {
            Some(_) => (DEFAULT_MAX_RECORD_SIZE, self.cover_interval_ms),
            None => (BULK_RECORD_SIZE, 0),
        };
        let max_datagram_size = link.as_ref().map_or(0, |link| link.receive_limit);
        let guard = self.admission.begin_handshake(address);
        let profile_id = profile
            .as_ref()
            .map_or(ProfileId::NONE, ProfilePolicy::profile);
        let handshake = async {
            receiver.set_limits(RecordLimits::new(max_record_size)?);
            let mut session =
                self.session(max_record_size, max_datagram_size, guard.retry(), profile)?;
            let context = self
                .handshake(
                    &mut session,
                    &sender,
                    &mut receiver,
                    (max_record_size, max_datagram_size),
                    profile_id,
                )
                .await?;
            Ok::<_, ServerError>((session, context))
        };
        let result = timeout(SESSION_HANDSHAKE_TIMEOUT, handshake)
            .await
            .unwrap_or(Err(ServerError::HandshakeTimeout));
        drop(guard);

        let (mut session, context) = match result {
            Ok(established) => established,
            Err(error) => {
                let framing_error = match error {
                    ServerError::Carrier(framing_error) => Some(framing_error),
                    ServerError::WebSocketFrame => Some(CarrierError::Failed),
                    _ => None,
                };
                let _ = sender.close(framing_error).await;
                receiver.drain().await;
                return;
            }
        };
        let (datagrams, queue) = match link.filter(|_| context.datagrams) {
            Some(link) => {
                session.limit_datagram_send(link.send_limit);
                let (carrier, queue) = Carrier::new(link);
                (Some(carrier), Some(queue))
            }
            None => (None, None),
        };
        let streams = Streams::new(context, queue);
        let driver = Driver::new(
            session,
            sender,
            receiver,
            datagrams,
            streams,
            cover_interval_ms,
            shutdown,
        );
        if let Err(error) = driver.run().await {
            eprintln!("rin-server: session ended: {error}");
        }
    }

    fn session(
        &self,
        max_record_size: u32,
        max_datagram_size: u32,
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
            params: self.params(
                (max_record_size, max_datagram_size),
                now,
                &Offer::default(),
                ProfileId::NONE,
            )?,
            version: PROTOCOL_VERSION,
            cipher_suite: CIPHER_SUITE,
            mux_limits: mux_limits(),
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            now,
        };
        Ok(match profile {
            Some(profile) => Session::new_profiled_server(config, profile)?,
            None => Session::new_server(config),
        })
    }

    fn params(
        &self,
        (max_record_size, max_datagram_size): (u32, u32),
        now: u64,
        offer: &Offer,
        profile: ProfileId,
    ) -> Result<Vec<u8>, ServerError> {
        let mut params = SessionParams::new();
        params.push(Param::MaxRecordSize(max_record_size));
        params.push(Param::InitialMaxData(RECEIVE_WINDOW));
        params.push(Param::InitMaxStrData(STREAM_RECEIVE_WINDOW));
        params.push(Param::InitMaxStr2(MAX_STREAMS_BIDI));
        params.push(Param::InitMaxStr1(0));
        if max_datagram_size != 0 {
            params.push(Param::MaxDatagramSize(max_datagram_size));
        }
        params.push(Param::IdleTimeoutMs(DEFAULT_IDLE_TIMEOUT_MS));
        params.push(Param::FeatureBits(offer.features));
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
        offer.push_services(&mut params);
        if profile != ProfileId::NONE {
            params.push(Param::ProfileSelected(profile.get()));
        }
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
        sizes: (u32, u32),
        profile: ProfileId,
    ) -> Result<Context, ServerError> {
        let mut retried = false;
        let mut context = None;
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
                    SessionEvent::ClientAuthenticated => {
                        context = self.accept(session, sizes, profile)?;
                    }
                    _ => {}
                }
            }
            while let Some(record) = session.poll_transmit()? {
                sender.send(record).await?;
            }
        }
        context.ok_or(ServerError::HandshakeRejected)
    }

    fn accept(
        &self,
        session: &mut Session,
        sizes: (u32, u32),
        profile: ProfileId,
    ) -> Result<Option<Context>, ServerError> {
        let revoked = session
            .verified_client()
            .is_some_and(|client| self.admission.is_revoked(client));
        if revoked {
            session.reject_client(ErrorCode::AUTHENTICATION_FAILED)?;
            return Ok(None);
        }
        let Ok(access) = Access::new(session.verified_client()) else {
            session.reject_client(ErrorCode::AUTHORIZATION_DENIED)?;
            return Ok(None);
        };
        let peer_features = session
            .peer_params()
            .map_or(0, |params| params.feature_bits());
        let datagrams = sizes.1 != 0
            && session
                .peer_params()
                .is_some_and(|params| params.max_datagram_size() != 0);
        let offer = Offer::new(&access, peer_features, self.gateway.is_some(), datagrams);
        let params = self.params(sizes, unix_time()?, &offer, profile)?;
        session.accept_client_with(&params, mux_limits())?;
        Ok(Some(Context {
            network: Arc::clone(&self.network),
            access,
            offer,
            capabilities: params,
            gateway: self.gateway.clone(),
            datagrams,
        }))
    }
}

const fn mux_limits() -> MuxLimits {
    MuxLimits::new(MAX_STREAMS_BIDI, 0, RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW)
}

fn random() -> Result<[u8; 32], ServerError> {
    let mut bytes = [0; 32];
    rand_bytes(&mut bytes).map_err(ServerError::Random)?;
    Ok(bytes)
}
