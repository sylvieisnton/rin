// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod http2;
mod stream;
mod webrtc;
mod websocket;
mod webtransport;

use std::time::Duration;

use rin_core::{
    CarrierError, CarrierShape, CompletedCover, CoverPhase, CoverStep, ProfileId, RecordLimits,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::config::{CarrierKind, Config, Endpoint};
use crate::discovery::ServerTrust;
use crate::error::ClientError;
use crate::tls::TlsClient;

pub const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_QUEUE_DEPTH: usize = 32;
const READ_CHUNK_SIZE: usize = 65_536;
const DATAGRAM_QUEUE_DEPTH: usize = 256;

const RESERVED_HEADERS: [&str; 6] = [
    "connection",
    "content-encoding",
    "content-length",
    "host",
    "transfer-encoding",
    "upgrade",
];
const RESERVED_HEADER_PREFIX: &str = "sec-websocket-";

pub(crate) trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

type Inbound = Result<Vec<u8>, ClientError>;

enum Outbound {
    Record(Vec<u8>),
    Pong,
    Close(Option<CarrierError>),
}

pub struct Dialed {
    pub sender: CarrierSender,
    pub receiver: CarrierReceiver,
    pub cover: Option<CompletedCover>,
    pub datagrams: Option<DatagramLink>,
}

pub struct DatagramLink {
    pub sender: mpsc::Sender<Vec<u8>>,
    pub receiver: mpsc::Receiver<Vec<u8>>,
    pub send_limit: usize,
    pub receive_limit: u32,
}

pub struct CarrierSender {
    queue: mpsc::Sender<Outbound>,
    writer: JoinHandle<Result<(), ClientError>>,
}

impl CarrierSender {
    pub async fn send(&self, record: Vec<u8>) -> Result<(), ClientError> {
        self.queue
            .send(Outbound::Record(record))
            .await
            .map_err(|_| ClientError::CarrierClosed)
    }

    pub(crate) fn reserve(&self) -> impl Future<Output = Result<SendPermit, ClientError>> + use<> {
        let queue = self.queue.clone();
        async move {
            queue
                .reserve_owned()
                .await
                .map(SendPermit)
                .map_err(|_| ClientError::CarrierClosed)
        }
    }

    pub async fn close(self, framing_error: Option<CarrierError>) -> Result<(), ClientError> {
        let Self { queue, mut writer } = self;
        let finished = tokio::time::timeout(CLOSE_TIMEOUT, async {
            let _ = queue.send(Outbound::Close(framing_error)).await;
            (&mut writer).await
        })
        .await;
        match finished {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(ClientError::CarrierClosed),
            Err(_) => {
                writer.abort();
                Err(ClientError::CarrierTimeout)
            }
        }
    }
}

pub(crate) struct SendPermit(mpsc::OwnedPermit<Outbound>);

impl SendPermit {
    pub(crate) fn send(self, record: Vec<u8>) {
        self.0.send(Outbound::Record(record));
    }
}

enum Source {
    Stream(stream::StreamReceiver),
    WebSocket(websocket::WebSocketReceiver),
    Http2(http2::Http2Receiver),
    WebTransport(webtransport::WebTransportReceiver),
    WebRtc(webrtc::WebRtcReceiver),
}

pub struct CarrierReceiver {
    source: Source,
}

impl CarrierReceiver {
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        match &mut self.source {
            Source::Stream(receiver) => receiver.receive().await,
            Source::WebSocket(receiver) => receiver.receive().await,
            Source::Http2(receiver) => receiver.receive().await,
            Source::WebTransport(receiver) => receiver.receive().await,
            Source::WebRtc(receiver) => receiver.receive().await,
        }
    }

    pub(crate) async fn drain(&mut self) {
        if let Source::Http2(receiver) = &mut self.source {
            let ended = async { while let Ok(Some(_)) = receiver.receive().await {} };
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, ended).await;
        }
    }

    pub fn set_limits(&mut self, limits: RecordLimits) {
        match &mut self.source {
            Source::Stream(receiver) => receiver.set_limits(limits),
            Source::WebSocket(receiver) => receiver.set_limits(limits),
            Source::Http2(receiver) => receiver.set_limits(limits),
            Source::WebTransport(receiver) => receiver.set_limits(limits),
            Source::WebRtc(receiver) => receiver.set_limits(limits),
        }
    }
}

pub async fn dial(
    config: &Config,
    trust: &ServerTrust,
    tls: &TlsClient,
) -> Result<Dialed, ClientError> {
    let profile_matches = match config.profile_id() {
        ProfileId::NONE => config.carrier != CarrierKind::Http2,
        ProfileId::HTTPS_WS => config.carrier == CarrierKind::WebSocket,
        ProfileId::H2_STREAM => config.carrier == CarrierKind::Http2,
        ProfileId::QUIC_WEBTRANSPORT => config.carrier == CarrierKind::WebTransport,
        _ => false,
    };
    if !profile_matches {
        return Err(if config.carrier == CarrierKind::Http2 {
            ClientError::ProfileRequired {
                carrier: config.carrier,
            }
        } else {
            ClientError::ProfileCarrierMismatch {
                carrier: config.carrier,
            }
        });
    }
    config.check_endpoint(&trust.endpoint, trust.subprotocol.as_deref())?;
    tokio::time::timeout(DIAL_TIMEOUT, dial_selected(config, trust, tls))
        .await
        .unwrap_or(Err(ClientError::CarrierTimeout))
}

async fn dial_selected(
    config: &Config,
    trust: &ServerTrust,
    tls: &TlsClient,
) -> Result<Dialed, ClientError> {
    match config.carrier {
        CarrierKind::Tls => stream::dial(&trust.endpoint, tls).await,
        CarrierKind::WebSocket => {
            websocket::dial(config, &trust.endpoint, trust.subprotocol.as_deref(), tls).await
        }
        CarrierKind::Http2 => http2::dial(config, &trust.endpoint, tls).await,
        CarrierKind::WebTransport => webtransport::dial(config, &trust.endpoint, tls).await,
        CarrierKind::WebRtc => webrtc::dial(&trust.endpoint, tls).await,
    }
}

fn merge_headers(
    headers: &mut Vec<(String, String)>,
    configured: &[(String, String)],
) -> Result<(), ClientError> {
    let mut placed = vec![false; headers.len()];
    let mut cursor = 0;
    for (name, value) in configured {
        let lowercase = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lowercase.as_str())
            || lowercase.starts_with(RESERVED_HEADER_PREFIX)
        {
            return Err(ClientError::ReservedHeader { name: name.clone() });
        }
        if let Some(offset) = headers[cursor..]
            .iter()
            .position(|(existing, _)| existing.eq_ignore_ascii_case(name))
        {
            let index = cursor + offset;
            headers[index] = (name.clone(), value.clone());
            placed[index] = true;
            cursor = index + 1;
            continue;
        }
        if let Some(index) =
            headers[..cursor]
                .iter()
                .enumerate()
                .position(|(index, (existing, _))| {
                    !placed[index] && existing.eq_ignore_ascii_case(name)
                })
        {
            headers.remove(index);
            placed.remove(index);
        }
        headers.push((name.clone(), value.clone()));
        placed.push(true);
        cursor = headers.len();
    }
    Ok(())
}

struct CoverRequest<'a> {
    endpoint: &'a Endpoint,
    alpn: &'a str,
    method: &'a str,
    subprotocol: Option<&'a str>,
    headers: &'a [(String, String)],
}

fn run_cover(
    config: &Config,
    request: CoverRequest<'_>,
    response: CoverStep<'_>,
) -> Result<Option<CompletedCover>, ClientError> {
    let Some(profile) = &config.profile else {
        return Ok(None);
    };
    let configured: Vec<(&str, &str)> = profile
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let sent: Vec<(&str, &str)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut cover = CoverPhase::new(CarrierShape::new(
        profile.shaping.profile,
        Some(request.endpoint.path()),
        request.endpoint.host(),
        request.subprotocol,
        &configured,
    )?);
    cover.observe(CoverStep::Tls {
        server_name: request.endpoint.host(),
        alpn: request.alpn,
    })?;
    cover.observe(CoverStep::HttpRequest {
        method: request.method,
        path: request.endpoint.path(),
        headers: &sent,
    })?;
    cover.observe(response)?;
    Ok(Some(cover.finish()?))
}
