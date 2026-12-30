// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quiche::h3::{self, NameValue};
use quiche::{RecvInfo, Shutdown};
use rin_core::{ProfilePolicy, ReadError, Reader, varint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::admission::HandshakeGuard;
use crate::camouflage::Camouflage;
use crate::listener::Shared;

use super::{CLOSE_TIMEOUT, DatagramLink, accept_stream};

pub(crate) const SEND_SIZE: usize = 1350;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const LINGER: Duration = Duration::from_secs(1);
const PIPE_SIZE: usize = 256 * 1024;
const CHUNK_SIZE: usize = 65_536;
const MAX_HEADER_SECTION_SIZE: u64 = 16_384;
const MAX_DATAGRAM_RECORD_SIZE: u32 = 1400;
const QUEUED_DATAGRAMS: usize = 256;
const STREAM_SIGNAL: u64 = 0x41;
const NO_ERROR: u64 = 0x100;
const INTERNAL_ERROR: u64 = 0x1;
const STREAM_REJECTED: u64 = 0x10b;
const SETTING_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;

pub(crate) struct Received {
    pub(crate) data: Vec<u8>,
    pub(crate) from: SocketAddr,
}

pub(crate) struct Link {
    connection: quiche::Connection,
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    packets: mpsc::Receiver<Received>,
    output: Vec<u8>,
}

impl Link {
    pub(crate) fn new(
        connection: quiche::Connection,
        socket: Arc<UdpSocket>,
        local: SocketAddr,
        packets: mpsc::Receiver<Received>,
    ) -> Self {
        Self {
            connection,
            socket,
            local,
            packets,
            output: vec![0; SEND_SIZE],
        }
    }

    fn receive(&mut self, first: Received) {
        let mut next = Some(first);
        while let Some(mut received) = next {
            let info = RecvInfo {
                from: received.from,
                to: self.local,
            };
            let _ = self.connection.recv(&mut received.data, info);
            next = self.packets.try_recv().ok();
        }
    }

    async fn flush(&mut self) {
        loop {
            match self.connection.send(&mut self.output) {
                Ok((length, info)) => {
                    let _ = self.socket.send_to(&self.output[..length], info.to).await;
                }
                Err(quiche::Error::Done) => return,
                Err(_) => {
                    let _ = self.connection.close(false, INTERNAL_ERROR, b"");
                    return;
                }
            }
        }
    }

    fn timer(&self) -> Duration {
        self.connection.timeout().unwrap_or(Duration::MAX)
    }

    fn is_over(&self) -> bool {
        self.connection.is_closed() || self.connection.is_draining()
    }

    fn readable(&self) -> Vec<u64> {
        self.connection.readable().collect()
    }

    fn discard_others(&mut self, connect: u64, data: u64, scratch: &mut [u8]) -> bool {
        let mut closed = false;
        for stream in self.readable() {
            if stream == data {
                continue;
            }
            if stream != connect && is_bidirectional(stream) {
                let _ = self
                    .connection
                    .stream_shutdown(stream, Shutdown::Read, STREAM_REJECTED);
                let _ = self
                    .connection
                    .stream_shutdown(stream, Shutdown::Write, STREAM_REJECTED);
                continue;
            }
            loop {
                match self.connection.stream_recv(stream, scratch) {
                    Ok((_, false)) => {}
                    Ok((_, true)) | Err(quiche::Error::StreamReset(_)) => {
                        closed |= stream == connect;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        closed
    }
}

struct Tunnel {
    connect: u64,
    data: u64,
    profile: Option<ProfilePolicy>,
    received: Vec<u8>,
}

pub(crate) async fn serve(
    mut link: Link,
    shared: Arc<Shared>,
    address: IpAddr,
    mut stopping: watch::Receiver<bool>,
    handshake: HandshakeGuard,
) {
    let established = timeout(
        HANDSHAKE_TIMEOUT,
        establish(&mut link, &shared.camouflage, &mut stopping),
    )
    .await;
    drop(handshake);
    if let Ok(Some(tunnel)) = established {
        bridge(&mut link, &shared, tunnel, address, stopping).await;
    }
    let _ = link.connection.close(true, NO_ERROR, b"");
    link.flush().await;
}

async fn establish(
    link: &mut Link,
    camouflage: &Camouflage,
    stopping: &mut watch::Receiver<bool>,
) -> Option<Tunnel> {
    let mut config = h3::Config::new().ok()?;
    config.set_max_field_section_size(MAX_HEADER_SECTION_SIZE);
    config.enable_extended_connect(true);
    config
        .set_additional_settings(vec![(SETTING_ENABLE_WEBTRANSPORT, 1)])
        .ok()?;

    let mut http = None;
    let mut accepted = None;
    let mut data = None;
    let mut received = Vec::new();
    let mut chunk = vec![0; CHUNK_SIZE];
    loop {
        link.flush().await;
        if link.is_over() {
            return None;
        }
        let timer = link.timer();
        tokio::select! {
            packet = link.packets.recv() => link.receive(packet?),
            () = sleep(timer) => link.connection.on_timeout(),
            _ = stopping.changed() => return None,
        }
        if http.is_none() && link.connection.is_established() {
            http = Some(h3::Connection::with_transport(&mut link.connection, &config).ok()?);
        }
        let Some(http) = &mut http else {
            continue;
        };
        if accepted.is_none() {
            accepted = accept(&mut link.connection, http, camouflage).ok()?;
        }
        let Some((connect, _)) = accepted else {
            continue;
        };

        for stream in link.readable() {
            if stream == connect || !is_client_bidirectional(stream) {
                continue;
            }
            if *data.get_or_insert(stream) != stream {
                continue;
            }
            let (length, finished) = match link.connection.stream_recv(stream, &mut chunk) {
                Ok(received) => received,
                Err(quiche::Error::Done) => continue,
                Err(_) => return None,
            };
            received.extend_from_slice(&chunk[..length]);
            if finished {
                return None;
            }
        }
        let Some(data) = data else {
            continue;
        };
        if let Some(length) = prefix_length(&received, connect)? {
            received.drain(..length);
            return Some(Tunnel {
                connect,
                data,
                profile: accepted.and_then(|(_, profile)| profile),
                received,
            });
        }
    }
}

type Accepted = Option<(u64, Option<ProfilePolicy>)>;

fn accept(
    connection: &mut quiche::Connection,
    http: &mut h3::Connection,
    camouflage: &Camouflage,
) -> Result<Accepted, h3::Error> {
    let mut scratch = [0; SEND_SIZE];
    loop {
        match http.poll(connection) {
            Ok((stream, h3::Event::Headers { list, .. })) => {
                let tunnel = authorize(&list, connection.server_name(), camouflage);
                let Some(profile) = tunnel else {
                    let headers = [h3::Header::new(b":status", b"404")];
                    http.send_response(connection, stream, &headers, true)?;
                    continue;
                };
                let headers = [
                    h3::Header::new(b":status", b"200"),
                    h3::Header::new(b"sec-webtransport-http3-draft", b"draft02"),
                ];
                http.send_response(connection, stream, &headers, false)?;
                return Ok(Some((stream, profile)));
            }
            Ok((stream, h3::Event::Data)) => {
                while http.recv_body(connection, stream, &mut scratch).is_ok() {}
            }
            Ok(_) => {}
            Err(h3::Error::Done) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
}

fn authorize(
    headers: &[h3::Header],
    server_name: Option<&str>,
    camouflage: &Camouflage,
) -> Option<Option<ProfilePolicy>> {
    let values = |name: &'static str| {
        headers
            .iter()
            .filter(move |header| header.name() == name.as_bytes())
            .map(|header| std::str::from_utf8(header.value()).ok())
    };
    let single = |name| {
        let mut values = values(name);
        let value = values.next()??;
        values.next().is_none().then_some(value)
    };
    if single(":method")? != "CONNECT"
        || single(":protocol")? != "webtransport"
        || single(":scheme")? != "https"
        || single(":authority")?.is_empty()
    {
        return None;
    }
    let origin = match values("origin").next() {
        Some(_) => Some(single("origin")?),
        None => None,
    };
    camouflage.connect(single(":path")?, origin, server_name)
}

fn prefix_length(input: &[u8], session: u64) -> Option<Option<usize>> {
    let mut reader = Reader::new(input);
    let signal = match reader.read_varint() {
        Ok(signal) => signal,
        Err(ReadError::Truncated) => return Some(None),
        Err(_) => return None,
    };
    let id = match reader.read_varint() {
        Ok(id) => id,
        Err(ReadError::Truncated) => return Some(None),
        Err(_) => return None,
    };
    (signal == STREAM_SIGNAL && id == session).then(|| Some(input.len() - reader.remaining()))
}

async fn bridge(
    link: &mut Link,
    shared: &Shared,
    tunnel: Tunnel,
    address: IpAddr,
    stopping: watch::Receiver<bool>,
) {
    let Tunnel {
        connect,
        data,
        profile,
        received,
    } = tunnel;
    let (near, far) = tokio::io::duplex(PIPE_SIZE);
    let (sender, receiver) = accept_stream(Box::new(far));
    let mut prefix = Vec::new();
    if varint::encode_into(connect / 4, &mut prefix).is_err() {
        return;
    }
    let (datagram_sender, mut outbound_datagrams) = mpsc::channel(QUEUED_DATAGRAMS);
    let (incoming_datagrams, datagram_receiver) = mpsc::channel(QUEUED_DATAGRAMS);
    let datagrams = link
        .connection
        .dgram_max_writable_len()
        .and_then(|length| length.checked_sub(prefix.len()))
        .map(|send_limit| DatagramLink {
            sender: datagram_sender,
            receiver: datagram_receiver,
            send_limit,
            receive_limit: MAX_DATAGRAM_RECORD_SIZE,
        });
    let mut datagrams_open = datagrams.is_some();
    let session = shared
        .sessions
        .serve(sender, receiver, profile, address, stopping, datagrams);
    tokio::pin!(session);
    let (mut from_session, mut to_session) = tokio::io::split(near);

    let mut inbound = received;
    let mut delivered = 0;
    let mut peer_finished = false;
    let mut input_open = true;
    let mut outbound = vec![0; CHUNK_SIZE];
    let mut queued = 0;
    let mut sent = 0;
    let mut output_open = true;
    let mut finished = false;
    let mut running = true;
    let mut linger = None;
    let mut scratch = vec![0; CHUNK_SIZE];

    loop {
        if link.discard_others(connect, data, &mut scratch) {
            linger.get_or_insert_with(|| Instant::now() + LINGER);
        }
        while let Ok(datagram) = link.connection.dgram_recv_vec() {
            if let Some(record) = datagram.strip_prefix(prefix.as_slice()) {
                let _ = incoming_datagrams.try_send(record.to_vec());
            }
        }
        if delivered == inbound.len() && !peer_finished {
            inbound.resize(CHUNK_SIZE, 0);
            delivered = 0;
            match link.connection.stream_recv(data, &mut inbound) {
                Ok((length, fin)) => {
                    inbound.truncate(length);
                    peer_finished = fin;
                }
                Err(quiche::Error::Done) => inbound.clear(),
                Err(_) => break,
            }
        }
        if delivered == inbound.len() && peer_finished && input_open {
            input_open = false;
            let _ = to_session.shutdown().await;
        }
        if sent < queued {
            match link
                .connection
                .stream_send(data, &outbound[sent..queued], false)
            {
                Ok(length) => sent += length,
                Err(quiche::Error::Done) => {}
                Err(_) => break,
            }
        }
        if !output_open && sent == queued && !finished {
            finished = link.connection.stream_send(data, &[], true).is_ok();
            let _ = link.connection.stream_send(connect, &[], true);
        }
        link.flush().await;
        if link.is_over() {
            break;
        }
        if !running && finished {
            linger.get_or_insert_with(|| Instant::now() + LINGER);
        }
        let timer = link.timer();

        tokio::select! {
            packet = link.packets.recv() => match packet {
                Some(packet) => link.receive(packet),
                None => break,
            },
            () = sleep(timer) => link.connection.on_timeout(),
            read = from_session.read(&mut outbound), if sent == queued && output_open => {
                sent = 0;
                queued = read.unwrap_or(0);
                output_open = queued != 0;
            }
            written = to_session.write(&inbound[delivered..]),
                if delivered < inbound.len() && input_open => match written {
                    Ok(length) if length != 0 => delivered += length,
                    _ => {
                        input_open = false;
                        delivered = inbound.len();
                    }
                },
            record = outbound_datagrams.recv(),
                if datagrams_open && !link.connection.is_dgram_send_queue_full() => match record {
                    Some(record) => {
                        let _ = link.connection.dgram_send_vec([&prefix[..], &record].concat());
                    }
                    None => datagrams_open = false,
                },
            () = &mut session, if running => running = false,
            () = sleep_until(linger.unwrap_or_else(Instant::now)), if linger.is_some() => break,
        }
    }

    drop((from_session, to_session));
    if running {
        let _ = timeout(CLOSE_TIMEOUT, session).await;
    }
}

const fn is_bidirectional(stream: u64) -> bool {
    stream & 0x2 == 0
}

const fn is_client_bidirectional(stream: u64) -> bool {
    stream & 0x3 == 0
}
