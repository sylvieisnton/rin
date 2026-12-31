// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;

use socket2::SockRef;
use str0m::ice::StunMessage;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::admission::ConnectionGuard;
use crate::carrier::webrtc::{self, Peer, Received, Routes};
use crate::error::ServerError;
use crate::quic::SOCKET_BUFFER_SIZE;
use crate::worker::{Dispatch, Slot};

pub(crate) const QUEUED_OFFERS: usize = 64;
const MAX_PACKET_SIZE: usize = 65_535;
const RECEIVE_RETRY_DELAY: Duration = Duration::from_millis(100);
const STUN_FIRST_BYTE_LIMIT: u8 = 4;

pub(crate) enum Rejection {
    Invalid,
    Busy,
}

pub(crate) struct Offer {
    pub(crate) sdp: String,
    pub(crate) address: IpAddr,
    pub(crate) admitted: ConnectionGuard,
    pub(crate) permit: OwnedSemaphorePermit,
    pub(crate) slot: Slot,
    pub(crate) reply: oneshot::Sender<Option<String>>,
}

pub(crate) fn listen(
    address: SocketAddr,
    candidate: IpAddr,
    workers: usize,
) -> Result<Vec<Endpoint>, ServerError> {
    let invalid = || ServerError::InvalidField {
        field: "webrtc_listen",
    };
    let mut endpoints = Vec::with_capacity(workers);
    for index in 0..workers {
        let port = u16::try_from(index)
            .ok()
            .and_then(|index| address.port().checked_add(index))
            .ok_or_else(invalid)?;
        let address = SocketAddr::new(address.ip(), port);
        let bind_error = |error| ServerError::Bind { address, error };
        let socket = StdUdpSocket::bind(address).map_err(bind_error)?;
        socket.set_nonblocking(true).map_err(bind_error)?;
        let options = SockRef::from(&socket);
        options
            .set_recv_buffer_size(SOCKET_BUFFER_SIZE)
            .map_err(bind_error)?;
        options
            .set_send_buffer_size(SOCKET_BUFFER_SIZE)
            .map_err(bind_error)?;
        endpoints.push(Endpoint { socket, candidate });
    }
    Ok(endpoints)
}

pub(crate) struct Endpoint {
    socket: StdUdpSocket,
    candidate: IpAddr,
}

impl Endpoint {
    pub(crate) fn start(
        self,
        offers: mpsc::Receiver<Offer>,
        dispatch: Arc<Dispatch>,
        stopping: watch::Receiver<bool>,
    ) -> io::Result<impl Future<Output = ()> + Send + use<>> {
        let router = Router {
            socket: Arc::new(UdpSocket::from_std(self.socket)?),
            candidate: self.candidate,
            routes: Arc::default(),
            offers,
            dispatch,
            stopping,
            connections: JoinSet::new(),
        };
        Ok(router.run())
    }
}

struct Router {
    socket: Arc<UdpSocket>,
    candidate: IpAddr,
    routes: Arc<Routes>,
    offers: mpsc::Receiver<Offer>,
    dispatch: Arc<Dispatch>,
    stopping: watch::Receiver<bool>,
    connections: JoinSet<()>,
}

impl Router {
    async fn run(mut self) {
        let mut buffer = vec![0; MAX_PACKET_SIZE];
        let mut stopping = self.stopping.clone();
        let mut stopped = false;
        while !stopped || !self.connections.is_empty() {
            tokio::select! {
                received = self.socket.recv_from(&mut buffer) => match received {
                    Ok((length, from)) => self.receive(&buffer[..length], from),
                    Err(_) => sleep(RECEIVE_RETRY_DELAY).await,
                },
                Some(offer) = self.offers.recv(), if !stopped => self.accept(offer),
                Some(_) = self.connections.join_next() => {}
                _ = stopping.changed(), if !stopped => stopped = true,
            }
        }
    }

    fn receive(&self, packet: &[u8], from: SocketAddr) {
        let is_stun = packet
            .first()
            .is_some_and(|&first| first < STUN_FIRST_BYTE_LIMIT);
        let by_fragment = is_stun
            .then(|| StunMessage::parse(packet).ok())
            .flatten()
            .and_then(|message| {
                let (local, _) = message.split_username()?;
                self.routes.by_fragment(local)
            });
        if let Some(route) = by_fragment.or_else(|| self.routes.by_address(from)) {
            let _ = route.try_send(Received {
                data: packet.to_vec(),
                from,
            });
        }
    }

    fn accept(&mut self, offer: Offer) {
        let Offer {
            sdp,
            address,
            admitted,
            permit,
            slot,
            reply,
        } = offer;
        let socket = Arc::clone(&self.socket);
        let Some((peer, answer)) = Peer::accept(&sdp, self.candidate, socket, &self.routes) else {
            let _ = reply.send(None);
            return;
        };
        if reply.send(Some(answer)).is_err() {
            return;
        }
        let handshake = self.dispatch.admission.begin_handshake(address);
        let shared = Arc::clone(&self.dispatch.shared);
        let stopping = self.stopping.clone();
        self.connections.spawn(async move {
            let _admitted = admitted;
            let _permit = permit;
            let _slot = slot;
            webrtc::serve(peer, shared, address, stopping, handshake).await;
        });
    }
}
