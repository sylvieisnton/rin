// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rin_core::service::{MAX_UDP_PAYLOAD_SIZE, ServiceId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};

use crate::error::ClientError;
use crate::session::SessionHandle;

use super::udp::require_udp;
use super::{Destination, connect_tcp, connect_udp, require_service};

pub const MAX_UDP_ASSOCIATIONS: usize = 16;
const UDP_QUEUE_LENGTH: usize = 64;
const COPY_BUFFER_SIZE: usize = 16_384;

pub struct TcpAdapter {
    session: Arc<SessionHandle>,
    listener: TcpListener,
    destination: Destination,
}

impl TcpAdapter {
    pub async fn bind(
        session: Arc<SessionHandle>,
        listen: SocketAddr,
        destination: Destination,
    ) -> Result<Self, ClientError> {
        require_loopback(listen)?;
        require_service(&session, ServiceId::TCP)?;
        destination.host()?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(ClientError::Local)?;
        Ok(Self {
            session,
            listener,
            destination,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ClientError> {
        self.listener.local_addr().map_err(ClientError::Local)
    }

    pub async fn serve(self) -> Result<(), ClientError> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        connections.spawn(relay(
                            self.session.clone(),
                            LocalStream { stream, clean: false },
                            self.destination.clone(),
                        ));
                    }
                    Err(error) => return Err(ClientError::Local(error)),
                },
                Some(_) = connections.join_next() => {}
                () = self.session.ended() => return Err(ClientError::SessionClosed),
            }
        }
    }
}

struct LocalStream {
    stream: TcpStream,
    clean: bool,
}

impl Drop for LocalStream {
    fn drop(&mut self) {
        if !self.clean {
            let _ = self.stream.set_zero_linger();
        }
    }
}

async fn relay(session: Arc<SessionHandle>, mut local: LocalStream, destination: Destination) {
    let copied = tokio::select! {
        copied = copy(&session, &mut local.stream, &destination) => copied,
        () = session.ended() => Err(ClientError::SessionClosed),
    };
    local.clean = copied.is_ok();
}

async fn copy(
    session: &SessionHandle,
    local: &mut TcpStream,
    destination: &Destination,
) -> Result<(), ClientError> {
    let (mut sender, mut receiver) = connect_tcp(session, destination, &[]).await?;
    let (mut reader, mut writer) = local.split();
    let upload = async {
        let mut buffer = vec![0; COPY_BUFFER_SIZE];
        loop {
            let length = reader.read(&mut buffer).await.map_err(ClientError::Local)?;
            if length == 0 {
                break;
            }
            sender.send(buffer[..length].to_vec()).await?;
        }
        sender.finish().await
    };
    let download = async {
        while let Some(data) = receiver.receive().await? {
            writer.write_all(&data).await.map_err(ClientError::Local)?;
        }
        writer.shutdown().await.map_err(ClientError::Local)
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

struct Association {
    outbound: mpsc::Sender<Vec<u8>>,
    last_used: u64,
}

pub struct UdpAdapter {
    session: Arc<SessionHandle>,
    socket: Arc<UdpSocket>,
    destination: Destination,
}

impl UdpAdapter {
    pub async fn bind(
        session: Arc<SessionHandle>,
        listen: SocketAddr,
        destination: Destination,
    ) -> Result<Self, ClientError> {
        require_loopback(listen)?;
        require_udp(&session)?;
        destination.host()?;
        let socket = UdpSocket::bind(listen).await.map_err(ClientError::Local)?;
        Ok(Self {
            session,
            socket: Arc::new(socket),
            destination,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ClientError> {
        self.socket.local_addr().map_err(ClientError::Local)
    }

    pub async fn serve(self) -> Result<(), ClientError> {
        let mut flows = JoinSet::new();
        let mut associations: HashMap<SocketAddr, Association> = HashMap::new();
        let mut buffer = vec![0; MAX_UDP_PAYLOAD_SIZE];
        let mut received: u64 = 0;
        loop {
            tokio::select! {
                datagram = self.socket.recv_from(&mut buffer) => {
                    let (length, peer) = datagram.map_err(ClientError::Local)?;
                    received += 1;
                    if !associations.contains_key(&peer) {
                        if associations.len() == MAX_UDP_ASSOCIATIONS {
                            evict(&mut associations);
                        }
                        let (outbound, queue) = mpsc::channel(UDP_QUEUE_LENGTH);
                        flows.spawn(associate(
                            self.session.clone(),
                            self.socket.clone(),
                            peer,
                            self.destination.clone(),
                            queue,
                        ));
                        associations.insert(peer, Association { outbound, last_used: received });
                    }
                    if let Some(association) = associations.get_mut(&peer) {
                        association.last_used = received;
                        let _ = association.outbound.try_send(buffer[..length].to_vec());
                    }
                }
                Some(flow) = flows.join_next() => ended_flow(flow)?,
                () = self.session.draining() => break,
                () = self.session.ended() => return Err(ClientError::SessionClosed),
            }
        }
        flows.shutdown().await;
        self.session.ended().await;
        Err(ClientError::Draining)
    }
}

async fn associate(
    session: Arc<SessionHandle>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    destination: Destination,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ClientError> {
    let (mut sender, mut receiver) = connect_udp(&session, &destination).await?;
    let upload = async {
        while let Some(payload) = queue.recv().await {
            sender.send(&payload).await?;
        }
        Ok(())
    };
    let download = async {
        while let Some(payload) = receiver.receive().await? {
            match socket.send_to(&payload, peer).await {
                Err(error) if error.kind() != io::ErrorKind::InvalidInput => {
                    return Err(ClientError::Local(error));
                }
                _ => {}
            }
        }
        Err(ClientError::FlowClosed)
    };
    tokio::select! {
        uploaded = upload => uploaded,
        downloaded = download => downloaded,
    }
}

fn evict(associations: &mut HashMap<SocketAddr, Association>) {
    let oldest = associations
        .iter()
        .min_by_key(|(_, association)| association.last_used)
        .map(|(peer, _)| *peer);
    if let Some(peer) = oldest {
        associations.remove(&peer);
    }
}

fn ended_flow(flow: Result<Result<(), ClientError>, JoinError>) -> Result<(), ClientError> {
    flow.unwrap_or(Err(ClientError::SessionClosed))
}

fn require_loopback(listen: SocketAddr) -> Result<(), ClientError> {
    if !listen.ip().is_loopback() {
        return Err(ClientError::ListenNotLoopback);
    }
    Ok(())
}
