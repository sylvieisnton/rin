// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::Mutex;
use std::time::Duration;

use btls::rand::rand_bytes;
use rin_core::params::{
    DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_RECORD_SIZE, FEATURE_IP, FEATURE_IP_DATAGRAM,
    FEATURE_UDP_DELIVERY_MODES, Param, Profile, SessionParams,
};
use rin_core::service::ServiceId;
use rin_core::{
    ClientAuth, ClientConfig, ErrorCode, MuxLimits, ProfilePolicy, RecordLimits, Session,
    SessionEvent, TimingMode,
};
use tokio::sync::mpsc;

use crate::carrier::{CarrierReceiver, CarrierSender, Dialed, dial};
use crate::config::{CarrierKind, Config};
use crate::credentials::load_credentials;
use crate::discovery::ServerTrust;
use crate::error::ClientError;
use crate::tls::TlsClient;

use super::driver::{Channels, Driver};
use super::{RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW, SessionHandle};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const PROTOCOL_VERSION: u16 = 0x0100;
const CIPHER_SUITE: u16 = 1;
const SERVICE_VERSION: u16 = 1;
const DATAGRAM_QUEUE_DEPTH: usize = 1024;
const BULK_RECORD_SIZE: u32 = 65_536;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requirements {
    pub features: u64,
    pub services: Vec<ServiceId>,
}

pub async fn connect(
    config: &Config,
    trust: &ServerTrust,
    tls: &TlsClient,
    requirements: &Requirements,
) -> Result<SessionHandle, ClientError> {
    let auth = load_credentials(&config.auth)?;
    let server_token_key = match (&auth, trust.token_key) {
        (_, Some(token_key)) => token_key,
        (ClientAuth::None, None) => [0; 32],
        (ClientAuth::Token { .. }, None) => return Err(ClientError::MissingTokenKeySource),
    };
    let required = requirements.features;
    let Dialed {
        sender,
        mut receiver,
        cover,
        datagrams,
    } = dial(config, trust, tls).await?;
    if datagrams.is_none() && required & FEATURE_IP_DATAGRAM != 0 {
        let _ = sender.close(None).await;
        return Err(ClientError::DatagramTunnelUnavailable);
    }
    let max_record_size = max_record_size(config);
    receiver.set_limits(RecordLimits::new(max_record_size)?);
    let mut offered = required | FEATURE_UDP_DELIVERY_MODES;
    if datagrams.is_some() && offered & FEATURE_IP != 0 {
        offered |= FEATURE_IP_DATAGRAM;
    }
    let client = ClientConfig {
        server_identity: trust.identity_key,
        server_token_key,
        client_nonce: random()?,
        client_eph_private: random()?,
        auth,
        params: client_params(
            config,
            max_record_size,
            offered,
            datagrams.as_ref().map(|link| link.receive_limit),
        )?,
        version_min: PROTOCOL_VERSION,
        version_max: PROTOCOL_VERSION,
        cipher_suite: CIPHER_SUITE,
        mux_limits: MuxLimits::new(0, 0, RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW),
        idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
    };
    let mut session = match (cover, &config.profile) {
        (Some(cover), Some(profile)) => Session::new_profiled_client(
            client,
            ProfilePolicy::new(cover, profile.shaping.clone(), random()?)?,
        )?,
        _ => Session::new_client(client)?,
    };

    if let Err(error) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake(&mut session, &sender, &mut receiver),
    )
    .await
    .unwrap_or(Err(ClientError::HandshakeTimeout))
    {
        let framing_error = match &error {
            ClientError::Carrier(framing_error) => Some(*framing_error),
            _ => None,
        };
        let _ = sender.close(framing_error).await;
        if matches!(error, ClientError::HandshakeRejected { .. }) {
            receiver.drain().await;
        }
        return Err(error);
    }

    if let Some(link) = &datagrams {
        session.limit_datagram_send(link.send_limit);
    }

    let (features, services, idle_timeout_ms, max_datagram_size) = {
        let peer = session.peer_params().ok_or(ClientError::SessionClosed)?;
        let services: Vec<u64> = peer
            .entries()
            .iter()
            .filter_map(|param| match param {
                Param::Service(service)
                    if (service.min_version..=service.max_version).contains(&SERVICE_VERSION) =>
                {
                    Some(service.service)
                }
                _ => None,
            })
            .collect();
        (
            peer.feature_bits(),
            services,
            peer.idle_timeout_ms(),
            peer.max_datagram_size(),
        )
    };
    let missing_features = required & !features;
    let missing_service = requirements
        .services
        .iter()
        .map(|service| service.to_u64())
        .find(|service| !services.contains(service));
    if missing_features != 0 || missing_service.is_some() {
        session.close(ErrorCode::UNSUPPORTED, &[])?;
        flush(&mut session, &sender).await?;
        sender.close(None).await?;
        receiver.drain().await;
        return Err(match missing_service {
            Some(service) => ClientError::MissingService { service },
            None => ClientError::MissingFeature {
                features: missing_features,
            },
        });
    }

    let cover_interval_ms = config
        .profile
        .as_ref()
        .map_or(0, |profile| profile.shaping.cover_interval_ms);
    let added_latency = config
        .profile
        .as_ref()
        .filter(|profile| profile.shaping.timing != TimingMode::None)
        .map_or(Duration::ZERO, |profile| {
            Duration::from_millis(u64::from(profile.shaping.max_delay_ms))
        });
    let (commands, queue) = mpsc::unbounded_channel();
    let (outgoing, outgoing_queue) = mpsc::channel(DATAGRAM_QUEUE_DEPTH);
    let has_datagrams = datagrams.is_some() && max_datagram_size != 0;
    let driver = Driver::new(
        session,
        sender,
        receiver,
        Channels {
            commands: queue,
            handle: commands.downgrade(),
            outgoing: outgoing_queue,
            datagrams,
        },
        Duration::from_millis(u64::from(idle_timeout_ms.min(DEFAULT_IDLE_TIMEOUT_MS))),
        cover_interval_ms,
    );
    let draining = driver.draining();
    Ok(SessionHandle {
        commands,
        driver: Mutex::new(Some(tokio::spawn(driver.run()))),
        features,
        services,
        draining,
        outgoing,
        has_datagrams,
        added_latency,
    })
}

async fn handshake(
    session: &mut Session,
    sender: &CarrierSender,
    receiver: &mut CarrierReceiver,
) -> Result<(), ClientError> {
    let mut retried = false;
    loop {
        flush(session, sender).await?;
        if session.is_established() {
            return Ok(());
        }
        let record = receiver
            .receive()
            .await?
            .ok_or(ClientError::CarrierClosed)?;
        for event in session.receive(&record)? {
            match event {
                SessionEvent::Retry { .. } if !retried => {
                    retried = true;
                    session.retry(random()?, random()?)?;
                }
                SessionEvent::Retry { .. } => {
                    return Err(ClientError::HandshakeRejected {
                        code: ErrorCode::PROTOCOL,
                    });
                }
                SessionEvent::HandshakeFailed { code } => {
                    flush(session, sender).await?;
                    return Err(ClientError::HandshakeRejected { code });
                }
                _ => {}
            }
        }
        if session.is_closed() {
            return Err(ClientError::SessionClosed);
        }
    }
}

async fn flush(session: &mut Session, sender: &CarrierSender) -> Result<(), ClientError> {
    while let Some(record) = session.poll_transmit()? {
        sender.send(record).await?;
    }
    Ok(())
}

fn max_record_size(config: &Config) -> u32 {
    let bulk = matches!(config.carrier, CarrierKind::Tls | CarrierKind::WebSocket);
    if bulk && config.profile.is_none() {
        BULK_RECORD_SIZE
    } else {
        DEFAULT_MAX_RECORD_SIZE
    }
}

fn client_params(
    config: &Config,
    max_record_size: u32,
    features: u64,
    max_datagram_size: Option<u32>,
) -> Result<Vec<u8>, ClientError> {
    let mut params = SessionParams::new();
    params.push(Param::MaxRecordSize(max_record_size));
    params.push(Param::InitialMaxData(RECEIVE_WINDOW));
    params.push(Param::InitMaxStrData(STREAM_RECEIVE_WINDOW));
    params.push(Param::InitMaxStr2(0));
    params.push(Param::InitMaxStr1(0));
    if let Some(size) = max_datagram_size {
        params.push(Param::MaxDatagramSize(size));
    }
    params.push(Param::IdleTimeoutMs(DEFAULT_IDLE_TIMEOUT_MS));
    params.push(Param::FeatureBits(features));
    if let Some(profile) = &config.profile {
        params.push(Param::Profile(vec![Profile {
            id: profile.shaping.profile.get(),
            padding: profile.shaping.padding.to_u8(),
            timing: profile.shaping.timing.to_u8(),
        }]));
    }
    let mut encoded = Vec::new();
    params
        .encode(&mut encoded)
        .map_err(|_| ClientError::InvalidRequest)?;
    Ok(encoded)
}

fn random() -> Result<[u8; 32], ClientError> {
    let mut bytes = [0; 32];
    rand_bytes(&mut bytes)?;
    Ok(bytes)
}
