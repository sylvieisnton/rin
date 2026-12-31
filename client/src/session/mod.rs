// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

mod connect;
mod datagram;
mod driver;
mod stream;

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rin_core::StreamId;
use rin_core::service::ServiceId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::error::ClientError;

use self::datagram::Outgoing;
use self::driver::Command;

const RECEIVE_WINDOW: u64 = 67_108_864;
const STREAM_RECEIVE_WINDOW: u64 = 33_554_432;

pub use self::connect::{HANDSHAKE_TIMEOUT, Requirements, connect};
pub(crate) use self::datagram::FlowKind;
pub use self::datagram::{DatagramReceiver, DatagramSender};
pub use self::driver::DRAIN_TIMEOUT;
pub use self::stream::{StreamReceiver, StreamSender};

pub struct SessionHandle {
    commands: mpsc::UnboundedSender<Command>,
    driver: Mutex<Option<JoinHandle<Result<(), ClientError>>>>,
    features: u64,
    services: Vec<u64>,
    draining: watch::Receiver<bool>,
    outgoing: mpsc::Sender<Outgoing>,
    has_datagrams: bool,
    added_latency: Duration,
}

impl SessionHandle {
    pub const fn features(&self) -> u64 {
        self.features
    }

    pub fn services(&self) -> &[u64] {
        &self.services
    }

    pub const fn has_datagrams(&self) -> bool {
        self.has_datagrams
    }

    pub const fn added_latency(&self) -> Duration {
        self.added_latency
    }

    pub(crate) async fn register_datagrams(
        &self,
        stream_id: StreamId,
        flow_id: u64,
        kind: FlowKind,
    ) -> Result<(DatagramSender, DatagramReceiver), ClientError> {
        let (reply, registered) = oneshot::channel();
        self.commands
            .send(Command::Register {
                stream_id,
                flow_id,
                kind,
                reply,
            })
            .map_err(|_| ClientError::SessionClosed)?;
        let registered = registered.await.map_err(|_| ClientError::SessionClosed)??;
        Ok(datagram::flow(
            flow_id,
            registered,
            self.outgoing.clone(),
            self.commands.clone(),
        ))
    }

    pub(crate) async fn update_ip_datagram_limit(
        &self,
        flow_id: u64,
        max_datagram_size: Option<u32>,
    ) -> Result<usize, ClientError> {
        let (reply, updated) = oneshot::channel();
        self.commands
            .send(Command::UpdateIpDatagramLimit {
                flow_id,
                max_datagram_size,
                reply,
            })
            .map_err(|_| ClientError::SessionClosed)?;
        updated.await.map_err(|_| ClientError::SessionClosed)?
    }

    pub(crate) async fn draining(&self) {
        let mut draining = self.draining.clone();
        if draining.wait_for(|draining| *draining).await.is_err() {
            self.ended().await;
        }
    }

    pub(crate) async fn ended(&self) {
        self.commands.closed().await;
    }

    pub async fn open(
        &self,
        service: ServiceId,
    ) -> Result<(StreamSender, StreamReceiver), ClientError> {
        let (reply, opened) = oneshot::channel();
        self.commands
            .send(Command::Open { service, reply })
            .map_err(|_| ClientError::SessionClosed)?;
        opened.await.map_err(|_| ClientError::SessionClosed)?
    }

    pub async fn shutdown(&self) -> Result<(), ClientError> {
        let _ = self.commands.send(Command::Close);
        self.join().await
    }

    pub async fn close(self) -> Result<(), ClientError> {
        self.shutdown().await
    }

    pub async fn closed(self) -> Result<(), ClientError> {
        self.join().await
    }

    async fn join(&self) -> Result<(), ClientError> {
        let driver = self
            .driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or(ClientError::SessionClosed)?;
        driver.await.unwrap_or(Err(ClientError::SessionClosed))
    }
}
