// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Bytes;
use hyper::header::CONTENT_TYPE;
use hyper::{Request, StatusCode};
use rin_core::{CarrierError, RecordLimits, validate_message};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use tokio::net::{UdpSocket, lookup_host};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::config::Endpoint;
use crate::error::ClientError;
use crate::http1;
use crate::tls::{Alpn, TlsClient, bind_udp};

use super::{
    CarrierReceiver, CarrierSender, DATAGRAM_QUEUE_DEPTH, DatagramLink, Dialed, Inbound, Outbound,
    SEND_QUEUE_DEPTH, Source, http2,
};

const RELIABLE_LABEL: &str = "rin-reliable";
const DATAGRAM_LABEL: &str = "rin-datagram";
const SDP_CONTENT_TYPE: &str = "application/sdp";
const MAX_SIGNAL_SIZE: usize = 16_384;
const MAX_CANDIDATES: usize = 64;
const CANDIDATE_PREFIX: &str = "a=candidate:";
const MEDIA_PREFIX: &str = "m=";
const DATA_MEDIA_PREFIX: &str = "m=application ";
const MESSAGE_SIZE_PREFIX: &str = "a=max-message-size:";
const DEFAULT_MESSAGE_SIZE: usize = 65_536;
const MAX_DATAGRAM_RECORD_SIZE: usize = 1200;
const MAX_PACKET_SIZE: usize = 65_535;
const INBOX_LIMIT: usize = 64;
const CLOSE_LINGER: Duration = Duration::from_millis(500);
const DRAIN_POLL: Duration = Duration::from_millis(20);

pub(super) struct WebRtcReceiver {
    messages: mpsc::Receiver<Inbound>,
    limits: RecordLimits,
}

impl WebRtcReceiver {
    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        let Some(message) = self.messages.recv().await else {
            return Ok(None);
        };
        let message = message?;
        validate_message(&message, self.limits)?;
        Ok(Some(message))
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.limits = limits;
    }
}

pub(super) async fn dial(endpoint: &Endpoint, tls: &TlsClient) -> Result<Dialed, ClientError> {
    let socket = local_socket(endpoint, tls).await?;
    let local = socket.local_addr().map_err(ClientError::Transport)?;
    let mut rtc = Rtc::builder()
        .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
        .build(Instant::now().into_std());
    rtc.add_local_candidate(Candidate::host(local, "udp").map_err(str0m::RtcError::from)?);
    let (reliable, datagram, offer, pending) = create_offer(&mut rtc)?;

    let answer = signal(endpoint, tls, offer).await?;
    let message_size = check_answer(&answer)?;
    rtc.sdp_api().accept_answer(
        pending,
        SdpAnswer::from_sdp_string(&answer).map_err(|_| ClientError::InvalidSignaling)?,
    )?;

    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (incoming, messages) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (datagram_queue, outbound_datagrams) = mpsc::channel(DATAGRAM_QUEUE_DEPTH);
    let (incoming_datagrams, datagrams) = mpsc::channel(DATAGRAM_QUEUE_DEPTH);
    let (opened, open) = oneshot::channel();
    let pump = Pump {
        rtc,
        socket,
        local,
        reliable,
        datagram,
        message_size,
        reliable_open: false,
        datagram_open: false,
        opened: Some(opened),
        outbound,
        incoming: incoming.clone(),
        outbound_datagrams,
        incoming_datagrams,
        inbox: VecDeque::new(),
    };
    let writer = tokio::spawn(async move {
        if let Err(error) = pump.run().await {
            let _ = incoming.try_send(Err(error));
        }
        Ok(())
    });
    let mut dialed = Dialed {
        sender: CarrierSender { queue, writer },
        receiver: CarrierReceiver {
            source: Source::WebRtc(WebRtcReceiver {
                messages,
                limits: RecordLimits::default(),
            }),
        },
        cover: None,
        datagrams: None,
    };
    if open.await.is_err() {
        return match dialed.receiver.receive().await {
            Err(error) => Err(error),
            Ok(_) => Err(ClientError::CarrierClosed),
        };
    }
    let limit = message_size.min(MAX_DATAGRAM_RECORD_SIZE);
    dialed.datagrams = Some(DatagramLink {
        sender: datagram_queue,
        receiver: datagrams,
        send_limit: limit,
        receive_limit: MAX_DATAGRAM_RECORD_SIZE as u32,
    });
    Ok(dialed)
}

async fn local_socket(endpoint: &Endpoint, tls: &TlsClient) -> Result<UdpSocket, ClientError> {
    let connect_error = |error| ClientError::Connect {
        host: endpoint.host().to_owned(),
        error,
    };
    let mut addresses: Vec<SocketAddr> = lookup_host((endpoint.host(), endpoint.port()))
        .await
        .map_err(connect_error)?
        .collect();
    addresses.sort_by_key(SocketAddr::is_ipv6);
    let mut failure = ClientError::CarrierClosed;
    for remote in addresses {
        let probe = match bind_udp(remote, None, tls.interface()) {
            Ok(probe) => probe,
            Err(error) => {
                failure = ClientError::Transport(error);
                continue;
            }
        };
        if let Err(error) = probe.connect(remote).await {
            failure = connect_error(error);
            continue;
        }
        let address = probe.local_addr().map_err(ClientError::Transport)?.ip();
        return bind_udp(remote, Some(address), tls.interface()).map_err(ClientError::Transport);
    }
    Err(failure)
}

fn create_offer(
    rtc: &mut Rtc,
) -> Result<(ChannelId, ChannelId, String, SdpPendingOffer), ClientError> {
    let mut changes = rtc.sdp_api();
    let reliable = changes.add_channel_with_config(ChannelConfig {
        label: RELIABLE_LABEL.to_owned(),
        negotiated: Some(0),
        ..ChannelConfig::default()
    });
    let datagram = changes.add_channel_with_config(ChannelConfig {
        label: DATAGRAM_LABEL.to_owned(),
        ordered: false,
        reliability: Reliability::MaxRetransmits { retransmits: 0 },
        negotiated: Some(1),
        ..ChannelConfig::default()
    });
    let (offer, pending) = changes.apply().ok_or(ClientError::InvalidSignaling)?;
    let offer = offer.to_sdp_string();
    if offer.len() > MAX_SIGNAL_SIZE {
        return Err(ClientError::InvalidSignaling);
    }
    Ok((reliable, datagram, offer, pending))
}

fn check_answer(answer: &str) -> Result<usize, ClientError> {
    let mut media = answer.lines().filter(|line| line.starts_with(MEDIA_PREFIX));
    let has_one_data_section = media
        .next()
        .is_some_and(|line| line.starts_with(DATA_MEDIA_PREFIX))
        && media.next().is_none();
    let candidates = answer
        .lines()
        .filter(|line| line.starts_with(CANDIDATE_PREFIX))
        .count();
    if !has_one_data_section || candidates > MAX_CANDIDATES {
        return Err(ClientError::InvalidSignaling);
    }
    let declared = answer
        .lines()
        .find_map(|line| line.strip_prefix(MESSAGE_SIZE_PREFIX));
    match declared {
        None => Ok(DEFAULT_MESSAGE_SIZE),
        Some(size) => match size.parse() {
            Ok(0) => Ok(usize::MAX),
            Ok(size) => Ok(size),
            Err(_) => Err(ClientError::InvalidSignaling),
        },
    }
}

async fn signal(
    endpoint: &Endpoint,
    tls: &TlsClient,
    offer: String,
) -> Result<String, ClientError> {
    let stream = tls
        .connect(endpoint.host(), endpoint.port(), Alpn::Web)
        .await?;
    let authority = endpoint.authority();
    let origin = format!("https://{authority}");
    let is_http2 = stream.ssl().selected_alpn_protocol() == Some(b"h2");
    let mut headers = http2::fetch_headers(&origin, true);
    for (name, value) in &mut headers {
        if name == "content-type" {
            SDP_CONTENT_TYPE.clone_into(value);
        }
    }

    if is_http2 {
        let sender = http2::handshake(stream).await?;
        let request = headers
            .iter()
            .fold(
                Request::post(format!("{origin}{}", endpoint.path())),
                |request, (name, value)| request.header(name, value),
            )
            .body(())
            .map_err(|_| ClientError::InvalidRequest)?;
        let (response, mut upload) = sender.ready().await?.send_request(request, false)?;
        upload.send_data(Bytes::from(offer), true)?;
        let response = response.await?;
        check_response(response.status(), response.headers().get(CONTENT_TYPE))?;
        let mut body = response.into_body();
        let mut answer = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            if chunk.len() > MAX_SIGNAL_SIZE - answer.len() {
                return Err(ClientError::InvalidSignaling);
            }
            answer.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len())?;
        }
        return String::from_utf8(answer).map_err(|_| ClientError::InvalidSignaling);
    }

    let response = http1::send(
        stream,
        &authority,
        endpoint.path(),
        &headers,
        Some(offer.as_bytes()),
    )
    .await?;
    check_response(response.status(), response.headers().get(CONTENT_TYPE))?;
    let answer = response
        .into_body()
        .read(MAX_SIGNAL_SIZE)
        .await
        .map_err(|_| ClientError::InvalidSignaling)?;
    String::from_utf8(answer).map_err(|_| ClientError::InvalidSignaling)
}

fn check_response(
    status: StatusCode,
    content_type: Option<&hyper::header::HeaderValue>,
) -> Result<(), ClientError> {
    if status != StatusCode::CREATED {
        return Err(ClientError::TunnelRejected {
            status: status.as_u16(),
        });
    }
    let is_sdp = content_type
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).trim())
        .is_some_and(|value| value.eq_ignore_ascii_case(SDP_CONTENT_TYPE));
    if !is_sdp {
        return Err(ClientError::InvalidSignaling);
    }
    Ok(())
}

struct Pump {
    rtc: Rtc,
    socket: UdpSocket,
    local: SocketAddr,
    reliable: ChannelId,
    datagram: ChannelId,
    message_size: usize,
    reliable_open: bool,
    datagram_open: bool,
    opened: Option<oneshot::Sender<()>>,
    outbound: mpsc::Receiver<Outbound>,
    incoming: mpsc::Sender<Inbound>,
    outbound_datagrams: mpsc::Receiver<Vec<u8>>,
    incoming_datagrams: mpsc::Sender<Vec<u8>>,
    inbox: VecDeque<Vec<u8>>,
}

impl Pump {
    async fn run(mut self) -> Result<(), ClientError> {
        let mut received = vec![0; MAX_PACKET_SIZE];
        let mut pending: Option<Vec<u8>> = None;
        let mut pending_datagram: Option<Vec<u8>> = None;
        let mut closing: Option<Instant> = None;
        let mut datagrams_open = true;
        let incoming = self.incoming.clone();
        loop {
            let is_open = self.opened.is_none();
            if is_open
                && let Some(record) = &pending
                && self.write(self.reliable, record)?
            {
                pending = None;
            }
            if let Some(datagram) = &pending_datagram
                && self.write(self.datagram, datagram)?
            {
                pending_datagram = None;
            }
            let deadline = self.drain().await?;
            if closing.is_some() && pending.is_none() && self.buffered() == 0 {
                break;
            }

            let wake = if closing.is_some() {
                deadline.min(Instant::now() + DRAIN_POLL)
            } else {
                deadline
            };
            tokio::select! {
                datagram = self.socket.recv_from(&mut received), if self.inbox.len() < INBOX_LIMIT => {
                    let (length, source) = datagram.map_err(ClientError::Transport)?;
                    if let Ok(receive) = Receive::new(
                        Protocol::Udp,
                        source,
                        self.local,
                        &received[..length],
                    ) {
                        let input = Input::Receive(Instant::now().into_std(), receive);
                        self.rtc.handle_input(input)?;
                    }
                }
                () = tokio::time::sleep_until(wake) => {
                    self.rtc.handle_input(Input::Timeout(Instant::now().into_std()))?;
                }
                message = self.outbound.recv(), if pending.is_none() && closing.is_none() => {
                    match message {
                        Some(Outbound::Record(record)) => {
                            if record.len() > self.message_size {
                                return Err(CarrierError::MessageTooLarge {
                                    size: record.len(),
                                    limit: self.message_size,
                                }
                                .into());
                            }
                            pending = Some(record);
                        }
                        Some(Outbound::Pong) => {}
                        Some(Outbound::Close(_)) | None => {
                            closing = Some(Instant::now() + CLOSE_LINGER);
                        }
                    }
                }
                datagram = self.outbound_datagrams.recv(),
                    if datagrams_open && pending_datagram.is_none() => match datagram {
                        Some(datagram) => pending_datagram = is_open.then_some(datagram),
                        None => datagrams_open = false,
                    },
                permit = incoming.reserve(), if !self.inbox.is_empty() => {
                    let Ok(permit) = permit else {
                        break;
                    };
                    if let Some(message) = self.inbox.pop_front() {
                        permit.send(Ok(message));
                    }
                }
            }
            if closing.is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
        }
        self.rtc.disconnect();
        self.drain().await?;
        Ok(())
    }

    fn write(&mut self, channel: ChannelId, message: &[u8]) -> Result<bool, ClientError> {
        let mut channel = self
            .rtc
            .channel(channel)
            .ok_or(ClientError::CarrierClosed)?;
        Ok(channel.write(true, message)?)
    }

    fn buffered(&mut self) -> usize {
        self.rtc
            .channel(self.reliable)
            .map_or(0, |mut channel| channel.buffered_amount())
    }

    async fn drain(&mut self) -> Result<Instant, ClientError> {
        loop {
            match self.rtc.poll_output()? {
                Output::Timeout(deadline) => return Ok(Instant::from_std(deadline)),
                Output::Transmit(transmit) => {
                    let _ = self
                        .socket
                        .send_to(&transmit.contents, transmit.destination)
                        .await;
                }
                Output::Event(Event::ChannelOpen(id, _)) => {
                    if id == self.reliable {
                        self.reliable_open = true;
                    } else if id == self.datagram {
                        self.datagram_open = true;
                    }
                    if self.reliable_open
                        && self.datagram_open
                        && let Some(opened) = self.opened.take()
                    {
                        let _ = opened.send(());
                    }
                }
                Output::Event(Event::ChannelData(data)) => {
                    if !data.binary {
                        return Err(CarrierError::Failed.into());
                    }
                    if data.id == self.reliable {
                        self.inbox.push_back(data.data);
                    } else if data.id == self.datagram {
                        let _ = self.incoming_datagrams.try_send(data.data);
                    }
                }
                Output::Event(Event::ChannelClose(_)) => return Err(ClientError::CarrierClosed),
                Output::Event(_) => {}
            }
        }
    }
}
