// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use quiche::h3::{self, NameValue};
use rin_core::{CompletedCover, CoverStep, RecordLimits, RecordReassembler};
use tokio::net::{UdpSocket, lookup_host};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::browser;
use crate::config::{Config, Endpoint};
use crate::error::ClientError;
use crate::tls::{TlsClient, bind_udp};

use super::{
    CarrierReceiver, CarrierSender, CoverRequest, DATAGRAM_QUEUE_DEPTH, DatagramLink, Dialed,
    Inbound, Outbound, READ_CHUNK_SIZE, SEND_QUEUE_DEPTH, Source, merge_headers, run_cover,
};

const ADDRESS_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_LINGER: Duration = Duration::from_millis(500);
const MAX_PACKET_SIZE: usize = 65_535;
const MAX_SEND_PACKET_SIZE: usize = 1350;
const MAX_DATAGRAM_RECORD_SIZE: u32 = 1400;

const SETTINGS_ENABLE_WEBTRANSPORT: u64 = 0x2b603742;
const CONNECT_STREAM: u64 = 0;
const DATA_STREAM: u64 = 4;
const DATA_STREAM_PREFIX: [u8; 3] = [0x40, 0x41, CONNECT_STREAM as u8];
const DATAGRAM_PREFIX: u8 = (CONNECT_STREAM / 4) as u8;
const H3_NO_ERROR: u64 = 0x100;

pub(super) struct WebTransportReceiver {
    chunks: mpsc::Receiver<Inbound>,
    reassembler: RecordReassembler,
    buffer: Vec<u8>,
    consumed: usize,
}

impl WebTransportReceiver {
    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        loop {
            let mut input = &self.buffer[self.consumed..];
            let record = self.reassembler.next_record(&mut input)?;
            self.consumed = self.buffer.len() - input.len();
            if record.is_some() {
                return Ok(record);
            }
            let Some(chunk) = self.chunks.recv().await else {
                self.reassembler.finish()?;
                return Ok(None);
            };
            self.buffer = chunk?;
            self.consumed = 0;
        }
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.reassembler.set_limits(limits);
    }
}

struct Quic {
    socket: UdpSocket,
    connection: quiche::Connection,
    local: SocketAddr,
    peer: SocketAddr,
    received: Vec<u8>,
    packet: Vec<u8>,
}

impl Quic {
    async fn flush(&mut self) -> Result<(), ClientError> {
        loop {
            let length = match self.connection.send(&mut self.packet) {
                Ok((length, _)) => length,
                Err(quiche::Error::Done) => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            self.socket
                .send(&self.packet[..length])
                .await
                .map_err(ClientError::Transport)?;
        }
    }

    fn accept(&mut self, length: usize) -> Result<(), ClientError> {
        let info = quiche::RecvInfo {
            from: self.peer,
            to: self.local,
        };
        match self.connection.recv(&mut self.received[..length], info) {
            Ok(_) | Err(quiche::Error::Done) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn step(&mut self) -> Result<(), ClientError> {
        self.flush().await?;
        if self.connection.is_closed() {
            return Err(ClientError::CarrierClosed);
        }
        let timeout = self.connection.timeout();
        tokio::select! {
            received = self.socket.recv(&mut self.received) => {
                let length = received.map_err(ClientError::Transport)?;
                self.accept(length)?;
            }
            () = tokio::time::sleep(timeout.unwrap_or_default()), if timeout.is_some() => {
                self.connection.on_timeout();
            }
        }
        Ok(())
    }
}

pub(super) async fn dial(
    config: &Config,
    endpoint: &Endpoint,
    tls: &TlsClient,
) -> Result<Dialed, ClientError> {
    let mut quic = connect(endpoint, tls).await?;
    let (mut http, headers) = request_session(&mut quic, config, endpoint).await?;
    await_response(&mut quic, &mut http).await?;
    let cover = session_cover(config, endpoint, &headers)?;

    let send_limit = quic
        .connection
        .dgram_max_writable_len()
        .map_or(0, |length| length.saturating_sub(1));
    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (incoming, chunks) = mpsc::channel(SEND_QUEUE_DEPTH);
    let (datagram_queue, outbound_datagrams) = mpsc::channel(DATAGRAM_QUEUE_DEPTH);
    let (incoming_datagrams, datagrams) = mpsc::channel(DATAGRAM_QUEUE_DEPTH);
    let pump = Pump {
        quic,
        outbound,
        incoming: incoming.clone(),
        outbound_datagrams,
        incoming_datagrams,
        pending: DATA_STREAM_PREFIX.to_vec(),
        written: 0,
    };
    Ok(Dialed {
        sender: CarrierSender {
            queue,
            writer: tokio::spawn(async move {
                if let Err(error) = pump.run().await {
                    let _ = incoming.try_send(Err(error));
                }
                Ok(())
            }),
        },
        receiver: CarrierReceiver {
            source: Source::WebTransport(WebTransportReceiver {
                chunks,
                reassembler: RecordReassembler::new(RecordLimits::default()),
                buffer: Vec::new(),
                consumed: 0,
            }),
        },
        cover,
        datagrams: (send_limit != 0).then_some(DatagramLink {
            sender: datagram_queue,
            receiver: datagrams,
            send_limit,
            receive_limit: MAX_DATAGRAM_RECORD_SIZE,
        }),
    })
}

async fn connect(endpoint: &Endpoint, tls: &TlsClient) -> Result<Quic, ClientError> {
    let connect_error = |error| ClientError::Connect {
        host: endpoint.host().to_owned(),
        error,
    };
    let mut failure = ClientError::CarrierTimeout;
    for peer in lookup_host((endpoint.host(), endpoint.port()))
        .await
        .map_err(connect_error)?
    {
        let attempt = handshake(peer, endpoint.host(), tls.ca_file(), tls.interface());
        match tokio::time::timeout(ADDRESS_TIMEOUT, attempt).await {
            Ok(Ok(quic)) => return Ok(quic),
            Ok(Err(error)) => failure = error,
            Err(_) => failure = ClientError::CarrierTimeout,
        }
    }
    Err(failure)
}

async fn handshake(
    peer: SocketAddr,
    host: &str,
    ca_file: Option<&Path>,
    interface: Option<&str>,
) -> Result<Quic, ClientError> {
    let transport_error = ClientError::Transport;
    let mut configuration = quiche::Config::chrome(h3::APPLICATION_PROTOCOL)?;
    configuration.verify_peer(true);
    configuration.set_max_send_udp_payload_size(MAX_SEND_PACKET_SIZE);
    if let Some(ca_file) = ca_file {
        let ca_file = ca_file.to_str().ok_or_else(|| ClientError::Io {
            path: ca_file.to_owned(),
            error: io::Error::new(io::ErrorKind::InvalidInput, "CA file path is not UTF-8"),
        })?;
        configuration.load_verify_locations_from_file(ca_file)?;
    }

    let socket = bind_udp(peer, None, interface).map_err(transport_error)?;
    socket.connect(peer).await.map_err(transport_error)?;
    let local = socket.local_addr().map_err(transport_error)?;
    let source = quiche::ConnectionId::from_ref(&[]);
    let connection = quiche::connect(Some(host), &source, local, peer, &mut configuration)?;
    let mut quic = Quic {
        socket,
        connection,
        local,
        peer,
        received: vec![0; MAX_PACKET_SIZE],
        packet: vec![0; MAX_SEND_PACKET_SIZE],
    };
    while !quic.connection.is_established() {
        quic.step().await?;
    }
    Ok(quic)
}

async fn request_session(
    quic: &mut Quic,
    config: &Config,
    endpoint: &Endpoint,
) -> Result<(h3::Connection, Vec<(String, String)>), ClientError> {
    let mut settings = h3::Config::chrome()?;
    settings.set_additional_settings(vec![(SETTINGS_ENABLE_WEBTRANSPORT, 1)])?;
    let mut http = h3::Connection::with_transport(&mut quic.connection, &settings)?;
    while http.peer_settings_raw().is_none() {
        quic.step().await?;
        drain_events(quic, &mut http)?;
    }
    let webtransport_enabled = http.extended_connect_enabled_by_peer()
        || http
            .peer_settings_raw()
            .is_some_and(|settings| settings.contains(&(SETTINGS_ENABLE_WEBTRANSPORT, 1)));
    if !webtransport_enabled || !http.dgram_enabled_by_peer(&quic.connection) {
        return Err(ClientError::WebTransportUnavailable);
    }

    let authority = endpoint.authority();
    let mut headers = vec![
        ("sec-webtransport-http3-draft02".to_owned(), "1".to_owned()),
        ("user-agent".to_owned(), browser::USER_AGENT.to_owned()),
        ("origin".to_owned(), format!("https://{authority}")),
    ];
    if let Some(profile) = &config.profile {
        merge_headers(&mut headers, &profile.headers)?;
    }
    let pseudo = [
        h3::Header::new(b":method", b"CONNECT"),
        h3::Header::new(b":protocol", b"webtransport"),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", authority.as_bytes()),
        h3::Header::new(b":path", endpoint.path().as_bytes()),
    ];
    let request: Vec<h3::Header> = pseudo
        .into_iter()
        .chain(headers.iter().map(|(name, value)| {
            h3::Header::new(name.to_ascii_lowercase().as_bytes(), value.as_bytes())
        }))
        .collect();
    let stream = http.send_request(&mut quic.connection, &request, false)?;
    if stream != CONNECT_STREAM {
        return Err(ClientError::InvalidRequest);
    }
    Ok((http, headers))
}

fn drain_events(quic: &mut Quic, http: &mut h3::Connection) -> Result<(), ClientError> {
    loop {
        match http.poll(&mut quic.connection) {
            Ok(_) => {}
            Err(h3::Error::Done) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

async fn await_response(quic: &mut Quic, http: &mut h3::Connection) -> Result<(), ClientError> {
    loop {
        match http.poll(&mut quic.connection) {
            Ok((CONNECT_STREAM, h3::Event::Headers { list, .. })) => {
                let status = list
                    .iter()
                    .find(|header| header.name() == b":status")
                    .and_then(|header| std::str::from_utf8(header.value()).ok())
                    .and_then(|status| status.parse().ok())
                    .unwrap_or(0);
                return match status {
                    200 => Ok(()),
                    status => Err(ClientError::TunnelRejected { status }),
                };
            }
            Ok((CONNECT_STREAM, h3::Event::Finished | h3::Event::Reset(_))) => {
                return Err(ClientError::CarrierClosed);
            }
            Ok(_) => {}
            Err(h3::Error::Done) => quic.step().await?,
            Err(error) => return Err(error.into()),
        }
    }
}

fn session_cover(
    config: &Config,
    endpoint: &Endpoint,
    headers: &[(String, String)],
) -> Result<Option<CompletedCover>, ClientError> {
    run_cover(
        config,
        CoverRequest {
            endpoint,
            alpn: "h3",
            method: "CONNECT",
            subprotocol: None,
            headers,
        },
        CoverStep::HttpResponse,
    )
}

struct Pump {
    quic: Quic,
    outbound: mpsc::Receiver<Outbound>,
    incoming: mpsc::Sender<Inbound>,
    outbound_datagrams: mpsc::Receiver<Vec<u8>>,
    incoming_datagrams: mpsc::Sender<Vec<u8>>,
    pending: Vec<u8>,
    written: usize,
}

impl Pump {
    async fn run(mut self) -> Result<(), ClientError> {
        let mut closing: Option<Instant> = None;
        let mut datagrams_open = true;
        let incoming = self.incoming.clone();
        loop {
            self.write()?;
            let is_blocked = self.read()?;
            self.read_datagrams()?;
            if self.connect_stream_ended() {
                break;
            }
            if closing.is_some() && self.written == self.pending.len() && !self.pending.is_empty() {
                self.finish_stream()?;
                self.pending.clear();
                self.written = 0;
            }
            self.quic.flush().await?;
            if self.quic.connection.is_closed() {
                if closing.is_some() {
                    return Ok(());
                }
                return Err(ClientError::CarrierClosed);
            }

            let timeout = self.quic.connection.timeout();
            let is_idle = self.written == self.pending.len();
            tokio::select! {
                received = self.quic.socket.recv(&mut self.quic.received) => {
                    let length = received.map_err(ClientError::Transport)?;
                    self.quic.accept(length)?;
                }
                () = tokio::time::sleep(timeout.unwrap_or_default()), if timeout.is_some() => {
                    self.quic.connection.on_timeout();
                }
                message = self.outbound.recv(), if is_idle && closing.is_none() => match message {
                    Some(Outbound::Record(record)) => {
                        self.pending = record;
                        self.written = 0;
                    }
                    Some(Outbound::Pong) => {}
                    Some(Outbound::Close(_)) | None => {
                        closing = Some(Instant::now() + CLOSE_LINGER);
                        self.finish_stream()?;
                    }
                },
                datagram = self.outbound_datagrams.recv(), if datagrams_open => match datagram {
                    Some(datagram) => self.write_datagram(&datagram),
                    None => datagrams_open = false,
                },
                permit = incoming.reserve(), if is_blocked => {
                    if permit.is_err() {
                        break;
                    }
                }
                () = tokio::time::sleep_until(closing.unwrap_or_else(Instant::now)),
                    if closing.is_some() => break,
            }
        }
        let _ = self.quic.connection.close(true, H3_NO_ERROR, b"");
        self.quic.flush().await
    }

    fn write(&mut self) -> Result<(), ClientError> {
        while self.written < self.pending.len() {
            match self.quic.connection.stream_send(
                DATA_STREAM,
                &self.pending[self.written..],
                false,
            ) {
                Ok(0) | Err(quiche::Error::Done) => break,
                Ok(length) => self.written += length,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn finish_stream(&mut self) -> Result<(), ClientError> {
        for stream in [DATA_STREAM, CONNECT_STREAM] {
            match self.quic.connection.stream_send(stream, b"", true) {
                Ok(_) | Err(quiche::Error::Done | quiche::Error::FinalSize) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn read(&mut self) -> Result<bool, ClientError> {
        while self.quic.connection.stream_readable(DATA_STREAM) {
            let Ok(permit) = self.incoming.try_reserve() else {
                return Ok(true);
            };
            let mut chunk = vec![0; READ_CHUNK_SIZE];
            match self.quic.connection.stream_recv(DATA_STREAM, &mut chunk) {
                Ok((length, is_final)) => {
                    chunk.truncate(length);
                    permit.send(Ok(chunk));
                    if is_final {
                        break;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(false)
    }

    fn connect_stream_ended(&mut self) -> bool {
        let mut discarded = [0; 512];
        let data_ended = self.quic.connection.stream_finished(DATA_STREAM);
        loop {
            match self
                .quic
                .connection
                .stream_recv(CONNECT_STREAM, &mut discarded)
            {
                Ok((_, false)) => {}
                Ok((_, true)) => return true,
                Err(quiche::Error::Done) => return data_ended,
                Err(_) => return true,
            }
        }
    }

    fn read_datagrams(&mut self) -> Result<(), ClientError> {
        loop {
            match self.quic.connection.dgram_recv_vec() {
                Ok(datagram) => {
                    if let Some((&DATAGRAM_PREFIX, record)) = datagram.split_first() {
                        let _ = self.incoming_datagrams.try_send(record.to_vec());
                    }
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn write_datagram(&mut self, record: &[u8]) {
        let mut datagram = Vec::with_capacity(record.len() + 1);
        datagram.push(DATAGRAM_PREFIX);
        datagram.extend_from_slice(record);
        let _ = self.quic.connection.dgram_send(&datagram);
    }
}
