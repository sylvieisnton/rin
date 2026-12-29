// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::convert::Infallible;
use std::future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use btls::ssl::NameType;
use hyper::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::admission::Admission;
use crate::camouflage::Camouflage;
use crate::carrier::{accept_stream, accept_websocket};
use crate::config::Config;
use crate::credentials::Credentials;
use crate::discovery::Publisher;
use crate::error::ServerError;
use crate::gateway::Gateway;
use crate::session::Acceptor;
use crate::tls::TlsServer;

pub const MAX_CONNECTIONS: usize = 1024;
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_REQUEST_BUFFER: usize = 16_384;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
enum Service {
    Https,
    Stream,
}

struct Shared {
    tls: TlsServer,
    publisher: Publisher,
    camouflage: Camouflage,
    sessions: Acceptor,
}

pub struct Relay {
    listener: TcpListener,
    address: SocketAddr,
    stream_listener: Option<TcpListener>,
    stream_address: Option<SocketAddr>,
    admission: Arc<Admission>,
    shared: Arc<Shared>,
    gateway: Option<Arc<Gateway>>,
}

impl Relay {
    pub async fn bind(config: &Config) -> Result<Self, ServerError> {
        let credentials = Credentials::load(config)?;
        let tls = TlsServer::new(&config.certificate_file, &config.private_key_file)?;
        let (listener, address) = listen(config.listen).await?;
        let (stream_listener, stream_address) = match config.stream_listen {
            Some(address) => {
                let (listener, address) = listen(address).await?;
                (Some(listener), Some(address))
            }
            None => (None, None),
        };
        let publisher = Publisher::open(config, &credentials)?;
        let admission = Arc::new(Admission::new(&config.revoked_tokens)?);
        let gateway = config.gateway.clone().map(Gateway::start).transpose()?;
        let shared = Arc::new(Shared {
            tls,
            publisher,
            camouflage: Camouflage::new(config),
            sessions: Acceptor::new(
                config,
                &credentials,
                Arc::clone(&admission),
                gateway.clone(),
            ),
        });
        Ok(Self {
            listener,
            address,
            stream_listener,
            stream_address,
            admission,
            shared,
            gateway,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub const fn stream_addr(&self) -> Option<SocketAddr> {
        self.stream_address
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let (stop, stopping) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let dispatcher = self
            .gateway
            .clone()
            .map(|gateway| tokio::spawn(gateway.dispatch()));
        tokio::pin!(shutdown);
        loop {
            let (permit, accepted, service) = tokio::select! {
                () = &mut shutdown => break,
                Some(_) = tasks.join_next() => continue,
                Some(next) = self.accept(&connections) => next,
            };
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("rin-server: accept failed: {error}");
                    sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            };
            let Some(guard) = self.admission.admit(peer.ip()) else {
                continue;
            };
            let shared = Arc::clone(&self.shared);
            let stopping = stopping.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let _guard = guard;
                let _ = match service {
                    Service::Https => serve_https(stream, peer.ip(), shared, stopping).await,
                    Service::Stream => serve_stream(stream, peer.ip(), shared, stopping).await,
                };
            });
        }

        stop.send_replace(true);
        let drained = async { while tasks.join_next().await.is_some() {} };
        let _ = timeout(SHUTDOWN_TIMEOUT, drained).await;
        tasks.shutdown().await;
        if let Some(dispatcher) = dispatcher {
            dispatcher.abort();
        }
        if let Some(gateway) = &self.gateway {
            gateway.shutdown();
        }
    }

    async fn accept(
        &self,
        connections: &Arc<Semaphore>,
    ) -> Option<(
        OwnedSemaphorePermit,
        io::Result<(TcpStream, SocketAddr)>,
        Service,
    )> {
        let permit = Arc::clone(connections).acquire_owned().await.ok()?;
        let stream_accepted = async {
            match &self.stream_listener {
                Some(listener) => listener.accept().await,
                None => future::pending().await,
            }
        };
        Some(tokio::select! {
            accepted = self.listener.accept() => (permit, accepted, Service::Https),
            accepted = stream_accepted => (permit, accepted, Service::Stream),
        })
    }
}

async fn listen(address: SocketAddr) -> Result<(TcpListener, SocketAddr), ServerError> {
    let bind_error = |error| ServerError::Bind { address, error };
    let listener = TcpListener::bind(address).await.map_err(bind_error)?;
    let local = listener.local_addr().map_err(bind_error)?;
    Ok((listener, local))
}

async fn serve_https(
    stream: TcpStream,
    address: IpAddr,
    shared: Arc<Shared>,
    mut stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let shutdown = stopping.clone();
    let accepted = Arc::new(Mutex::new(None));
    let exchange = async {
        let stream = shared.tls.accept(stream).await?;
        let server_name = stream
            .ssl()
            .servername(NameType::HOST_NAME)
            .map(str::to_owned);
        let alpn =
            String::from_utf8_lossy(stream.ssl().selected_alpn_protocol().unwrap_or_default())
                .into_owned();
        let service = service_fn(|mut request: Request<Incoming>| {
            let upgrade = shared
                .camouflage
                .upgrade(&request, server_name.as_deref(), &alpn);
            let response = match upgrade {
                Some(upgrade) => {
                    *accepted.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((hyper::upgrade::on(&mut request), upgrade.profile));
                    upgrade.response
                }
                None => shared.publisher.respond(&request),
            };
            future::ready(Ok::<_, Infallible>(response))
        });
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(MAX_REQUEST_BUFFER)
            .title_case_headers(true)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
        Ok::<_, ServerError>(())
    };
    tokio::select! {
        result = timeout(CONNECTION_TIMEOUT, exchange) => {
            result.map_err(|_| ServerError::HandshakeTimeout)??;
        }
        _ = stopping.changed() => return Ok(()),
    }

    let upgrade = accepted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some((upgrade, profile)) = upgrade else {
        return Ok(());
    };
    let upgraded = timeout(HEADER_TIMEOUT, upgrade)
        .await
        .map_err(|_| ServerError::HandshakeTimeout)??;
    let (sender, receiver) = accept_websocket(Box::new(TokioIo::new(upgraded)));
    shared
        .sessions
        .serve(sender, receiver, profile, address, shutdown)
        .await;
    Ok(())
}

async fn serve_stream(
    stream: TcpStream,
    address: IpAddr,
    shared: Arc<Shared>,
    stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let stream = shared.tls.accept(stream).await?;
    let (sender, receiver) = accept_stream(Box::new(stream));
    shared
        .sessions
        .serve(sender, receiver, None, address, stopping)
        .await;
    Ok(())
}
