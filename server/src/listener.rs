// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::convert::Infallible;
use std::future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use crate::config::Config;
use crate::credentials::Credentials;
use crate::discovery::Publisher;
use crate::error::ServerError;
use crate::tls::TlsServer;

pub const MAX_CONNECTIONS: usize = 1024;
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BUFFER: usize = 16_384;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

pub struct Relay {
    listener: TcpListener,
    address: SocketAddr,
    tls: TlsServer,
    publisher: Arc<Publisher>,
}

impl Relay {
    pub async fn bind(config: &Config) -> Result<Self, ServerError> {
        let credentials = Credentials::load(config)?;
        let tls = TlsServer::new(&config.certificate_file, &config.private_key_file)?;
        let bind_error = |error| ServerError::Bind {
            address: config.listen,
            error,
        };
        let listener = TcpListener::bind(config.listen).await.map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        let publisher = Arc::new(Publisher::open(config, &credentials)?);
        Ok(Self {
            listener,
            address,
            tls,
            publisher,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn serve(self) {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        while let Ok(permit) = connections.clone().acquire_owned().await {
            let stream = match self.listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    eprintln!("rin-server: accept failed: {error}");
                    sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            };
            let tls = self.tls.clone();
            let publisher = self.publisher.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(CONNECTION_TIMEOUT, handle(stream, tls, publisher)).await;
            });
        }
    }
}

async fn handle(
    stream: TcpStream,
    tls: TlsServer,
    publisher: Arc<Publisher>,
) -> Result<(), ServerError> {
    let stream = tls.accept(stream).await?;
    let service = service_fn(move |request: Request<Incoming>| {
        future::ready(Ok::<_, Infallible>(publisher.respond(&request)))
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_REQUEST_BUFFER)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}
