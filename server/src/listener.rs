// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::admission::Admission;
use crate::camouflage::Camouflage;
use crate::config::Config;
use crate::credentials::Credentials;
use crate::discovery::Publisher;
use crate::error::ServerError;
use crate::gateway::Gateway;
use crate::quic::{self, Endpoint};
use crate::rtc;
use crate::session::Acceptor;
use crate::steer::Steering;
use crate::tls::TlsServer;
use crate::worker::{self, Listeners, Pool, Service};

pub const MAX_CONNECTIONS: usize = 1024;
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(45);

pub(crate) struct Shared {
    pub(crate) tls: TlsServer,
    pub(crate) publisher: Publisher,
    pub(crate) camouflage: Camouflage,
    pub(crate) sessions: Acceptor,
}

pub struct Relay {
    cores: Vec<usize>,
    listeners: Vec<Listeners>,
    address: SocketAddr,
    stream_address: Option<SocketAddr>,
    endpoints: Vec<Endpoint>,
    signaled: Vec<rtc::Endpoint>,
    steering: Option<Arc<Steering>>,
    webtransport_address: Option<SocketAddr>,
    webrtc_address: Option<SocketAddr>,
    admission: Arc<Admission>,
    shared: Arc<Shared>,
    gateway: Option<Arc<Gateway>>,
}

impl Relay {
    pub async fn bind(config: &Config) -> Result<Self, ServerError> {
        let credentials = Credentials::load(config)?;
        let tls = TlsServer::new(&config.certificate_file, &config.private_key_file)?;
        let cores = worker::available_cores().map_err(ServerError::Worker)?;
        let mut listeners: Vec<Listeners> = cores.iter().map(|_| Vec::new()).collect();
        let address = worker::listen(config.listen, Service::Https, &mut listeners)?;
        let stream_address = config
            .stream_listen
            .map(|address| worker::listen(address, Service::Stream, &mut listeners))
            .transpose()?;
        let mut endpoints = Vec::new();
        let mut steering = None;
        let mut webtransport_address = None;
        if let Some(listen) = config.webtransport_listen {
            let (sockets, address) = quic::listen(listen, cores.len())?;
            let attached = Steering::attach(&sockets)?;
            for socket in sockets {
                endpoints.push(Endpoint::new(
                    socket,
                    &config.certificate_file,
                    &config.private_key_file,
                    Arc::clone(&attached),
                )?);
            }
            steering = Some(attached);
            webtransport_address = Some(address);
        }
        let webrtc_address = config.webrtc_listen;
        let signaled = match (config.webrtc_listen, config.webrtc_candidate) {
            (Some(listen), Some(candidate)) => rtc::listen(listen, candidate, cores.len())?,
            _ => Vec::new(),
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
            cores,
            listeners,
            address,
            stream_address,
            endpoints,
            signaled,
            steering,
            webtransport_address,
            webrtc_address,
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

    pub const fn webtransport_addr(&self) -> Option<SocketAddr> {
        self.webtransport_address
    }

    pub const fn webrtc_addr(&self) -> Option<SocketAddr> {
        self.webrtc_address
    }

    pub fn webrtc_ports(&self) -> usize {
        self.signaled.len()
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<(), ServerError> {
        let dispatcher = self
            .gateway
            .clone()
            .map(|gateway| tokio::spawn(gateway.dispatch()));
        let sweeper = self
            .steering
            .clone()
            .map(|steering| tokio::spawn(steering.sweep()));
        let started = Pool::start(
            &self.cores,
            self.listeners,
            self.endpoints,
            self.signaled,
            self.steering,
            self.admission,
            self.shared,
        );
        let served = match started {
            Ok(pool) => {
                shutdown.await;
                pool.stop().await;
                Ok(())
            }
            Err(error) => Err(error),
        };
        if let Some(sweeper) = sweeper {
            sweeper.abort();
        }
        if let Some(dispatcher) = dispatcher {
            dispatcher.abort();
        }
        if let Some(gateway) = &self.gateway {
            gateway.shutdown();
        }
        served
    }
}
