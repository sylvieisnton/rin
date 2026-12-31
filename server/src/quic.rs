// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use btls::rand::rand_bytes;
use quiche::{ConnectionId, Header, Type as PacketType};
use rin_core::crypto::hmac_sha256;
use rin_core::params::DEFAULT_IDLE_TIMEOUT_MS;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::carrier::webtransport::{self, Link, Received, SEND_SIZE};
use crate::discovery::unix_time;
use crate::error::ServerError;
use crate::steer::{MAX_ID_LENGTH, Steering};
use crate::worker::Dispatch;

const SERVER_ID_LENGTH: usize = 16;
const MIN_INITIAL_ID_LENGTH: usize = 8;
const MIN_INITIAL_SIZE: usize = 1200;
const MAX_PACKET_SIZE: usize = 65_535;
const QUEUED_PACKETS: usize = 512;
pub(crate) const SOCKET_BUFFER_SIZE: usize = 4 << 20;
const RECEIVE_RETRY_DELAY: Duration = Duration::from_millis(100);
const CONNECTION_WINDOW: u64 = 4 << 20;
const STREAM_WINDOW: u64 = 2 << 20;
const MAX_BIDI_STREAMS: u64 = 4;
const MAX_UNI_STREAMS: u64 = 8;
const QUEUED_DATAGRAMS: usize = 1024;
const RETRY_LABEL: &[u8] = b"rin-quic-retry";

pub(crate) fn listen(
    address: SocketAddr,
    workers: usize,
) -> Result<(Vec<StdUdpSocket>, SocketAddr), ServerError> {
    let bind_error = |error| ServerError::Bind { address, error };
    drop(StdUdpSocket::bind(address).map_err(bind_error)?);
    let mut local = address;
    let mut sockets = Vec::with_capacity(workers);
    for _ in 0..workers {
        let socket = listen_shared(local).map_err(bind_error)?;
        local = socket.local_addr().map_err(bind_error)?;
        sockets.push(socket);
    }
    Ok((sockets, local))
}

fn listen_shared(address: SocketAddr) -> io::Result<StdUdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.set_reuse_port(true)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn config(certificate_file: &Path, private_key_file: &Path) -> Result<quiche::Config, ServerError> {
    let path = |file: &Path| {
        file.to_str()
            .map(str::to_owned)
            .ok_or_else(|| ServerError::InvalidCertificate {
                path: file.to_owned(),
            })
    };
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.load_cert_chain_from_pem_file(&path(certificate_file)?)?;
    config.load_priv_key_from_pem_file(&path(private_key_file)?)?;
    config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
    config.set_max_idle_timeout(u64::from(DEFAULT_IDLE_TIMEOUT_MS));
    config.set_max_send_udp_payload_size(SEND_SIZE);
    config.set_initial_max_data(CONNECTION_WINDOW);
    config.set_initial_max_stream_data_bidi_local(STREAM_WINDOW);
    config.set_initial_max_stream_data_bidi_remote(STREAM_WINDOW);
    config.set_initial_max_stream_data_uni(STREAM_WINDOW);
    config.set_initial_max_streams_bidi(MAX_BIDI_STREAMS);
    config.set_initial_max_streams_uni(MAX_UNI_STREAMS);
    config.set_disable_active_migration(true);
    config.enable_dgram(true, QUEUED_DATAGRAMS, QUEUED_DATAGRAMS);
    Ok(config)
}

pub(crate) struct Endpoint {
    socket: StdUdpSocket,
    config: quiche::Config,
    steering: Arc<Steering>,
}

impl Endpoint {
    pub(crate) fn new(
        socket: StdUdpSocket,
        certificate_file: &Path,
        private_key_file: &Path,
        steering: Arc<Steering>,
    ) -> Result<Self, ServerError> {
        Ok(Self {
            socket,
            config: config(certificate_file, private_key_file)?,
            steering,
        })
    }

    pub(crate) fn start(
        self,
        worker: usize,
        dispatch: Arc<Dispatch>,
        stopping: watch::Receiver<bool>,
    ) -> io::Result<impl Future<Output = ()> + Send + use<>> {
        let local = self.socket.local_addr()?;
        let router = Router {
            socket: Arc::new(UdpSocket::from_std(self.socket)?),
            local,
            config: self.config,
            steering: self.steering,
            worker,
            dispatch,
            stopping,
            routes: HashMap::new(),
            connections: JoinSet::new(),
        };
        Ok(router.run())
    }
}

struct Router {
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    config: quiche::Config,
    steering: Arc<Steering>,
    worker: usize,
    dispatch: Arc<Dispatch>,
    stopping: watch::Receiver<bool>,
    routes: HashMap<Vec<u8>, mpsc::Sender<Received>>,
    connections: JoinSet<[Vec<u8>; 2]>,
}

impl Router {
    async fn run(mut self) {
        let mut buffer = vec![0; MAX_PACKET_SIZE];
        let mut stopping = self.stopping.clone();
        let mut stopped = false;
        while !stopped || !self.connections.is_empty() {
            tokio::select! {
                received = self.socket.recv_from(&mut buffer) => match received {
                    Ok((length, from)) => self.receive(&mut buffer[..length], from, stopped).await,
                    Err(_) => sleep(RECEIVE_RETRY_DELAY).await,
                },
                Some(ended) = self.connections.join_next() => {
                    if let Ok(ids) = ended {
                        self.remove(&ids);
                    }
                }
                _ = stopping.changed(), if !stopped => stopped = true,
            }
        }
    }

    async fn receive(&mut self, packet: &mut [u8], from: SocketAddr, stopped: bool) {
        let Ok(header) = Header::from_slice(packet, SERVER_ID_LENGTH) else {
            if let Some(dcid) = long_header_dcid(packet) {
                self.steering.settle(dcid);
            }
            return;
        };
        if let Some(route) = self.routes.get(header.dcid.as_ref()) {
            self.steering.settle(&header.dcid);
            let _ = route.try_send(Received {
                data: packet.to_vec(),
                from,
            });
            return;
        }
        if header.ty == PacketType::Short {
            return;
        }
        if !stopped {
            self.accept(&header, packet, from).await;
        }
        self.steering.settle(&header.dcid);
    }

    async fn accept(&mut self, header: &Header<'_>, packet: &[u8], from: SocketAddr) {
        if packet.len() < MIN_INITIAL_SIZE || header.ty == PacketType::VersionNegotiation {
            return;
        }
        if !quiche::version_is_supported(header.version) {
            let mut response = [0; SEND_SIZE];
            if let Ok(length) = quiche::negotiate_version(&header.scid, &header.dcid, &mut response)
            {
                let _ = self.socket.send_to(&response[..length], from).await;
            }
            return;
        }
        if header.ty != PacketType::Initial || header.dcid.len() < MIN_INITIAL_ID_LENGTH {
            return;
        }
        let token = header.token.as_deref().unwrap_or_default();
        let (source, original) = if token.is_empty() {
            if self.dispatch.admission.is_loaded() {
                self.retry(header, from).await;
                return;
            }
            let Some(source) = random_id() else {
                return;
            };
            (source.to_vec(), None)
        } else {
            let Some(original) = self.validate(token, &header.dcid, from) else {
                return;
            };
            (header.dcid.to_vec(), Some(original))
        };

        let Some(admitted) = self.dispatch.admission.admit(from.ip()) else {
            return;
        };
        let Ok(permit) = Arc::clone(&self.dispatch.connections).try_acquire_owned() else {
            return;
        };
        let original = original.map(ConnectionId::from_vec);
        let Ok(connection) = quiche::accept(
            &ConnectionId::from_ref(&source),
            original.as_ref(),
            self.local,
            from,
            &mut self.config,
        ) else {
            return;
        };

        let (route, packets) = mpsc::channel(QUEUED_PACKETS);
        let _ = route.try_send(Received {
            data: packet.to_vec(),
            from,
        });
        let ids = [source, header.dcid.to_vec()];
        for id in &ids {
            self.routes.insert(id.clone(), route.clone());
            self.steering.register(id, self.worker);
        }
        let slot = self.dispatch.balance.claim(self.worker);
        let handshake = self.dispatch.admission.begin_handshake(from.ip());
        let link = Link::new(connection, Arc::clone(&self.socket), self.local, packets);
        let shared = Arc::clone(&self.dispatch.shared);
        let stopping = self.stopping.clone();
        let address: IpAddr = from.ip();
        self.connections.spawn(async move {
            let _admitted = admitted;
            let _permit = permit;
            let _slot = slot;
            webtransport::serve(link, shared, address, stopping, handshake).await;
            ids
        });
    }

    fn remove(&mut self, ids: &[Vec<u8>]) {
        for id in ids {
            self.routes.remove(id);
            self.steering.forget(id);
        }
    }

    async fn retry(&self, header: &Header<'_>, from: SocketAddr) {
        let Some(source) = random_id() else {
            return;
        };
        let Ok(length) = u8::try_from(header.dcid.len()) else {
            return;
        };
        let Some(binding) = binding(&header.dcid, &source) else {
            return;
        };
        let Ok(now) = unix_time() else {
            return;
        };
        let Some(cookie) = self.dispatch.admission.issue_cookie(from, &binding, now) else {
            return;
        };
        let mut token = vec![length];
        token.extend_from_slice(&header.dcid);
        token.extend_from_slice(&cookie);

        let mut response = [0; SEND_SIZE];
        if let Ok(length) = quiche::retry(
            &header.scid,
            &header.dcid,
            &ConnectionId::from_ref(&source),
            &token,
            header.version,
            &mut response,
        ) {
            let _ = self.socket.send_to(&response[..length], from).await;
        }
    }

    fn validate(&self, token: &[u8], source: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        let (&length, rest) = token.split_first()?;
        let length = usize::from(length);
        if length > MAX_ID_LENGTH || length > rest.len() || source.len() != SERVER_ID_LENGTH {
            return None;
        }
        let (original, cookie) = rest.split_at(length);
        let binding = binding(original, source)?;
        let now = unix_time().ok()?;
        self.dispatch
            .admission
            .verify_cookie(from, &binding, now, cookie)
            .then(|| original.to_vec())
    }
}

fn long_header_dcid(packet: &[u8]) -> Option<&[u8]> {
    let &first = packet.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let length = usize::from(*packet.get(5)?);
    if length == 0 || length > MAX_ID_LENGTH {
        return None;
    }
    packet.get(6..6 + length)
}

fn random_id() -> Option<[u8; SERVER_ID_LENGTH]> {
    let mut id = [0; SERVER_ID_LENGTH];
    rand_bytes(&mut id).ok()?;
    Some(id)
}

fn binding(original: &[u8], source: &[u8]) -> Option<[u8; 32]> {
    let mut input = vec![u8::try_from(original.len()).ok()?];
    input.extend_from_slice(original);
    input.extend_from_slice(source);
    hmac_sha256(RETRY_LABEL, &input).ok()
}
