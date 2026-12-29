// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

mod connect;
mod driver;
mod stream;

use rin_core::service::ServiceId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::error::ClientError;

use self::driver::Command;

pub use self::connect::{HANDSHAKE_TIMEOUT, Requirements, connect};
pub use self::driver::DRAIN_TIMEOUT;
pub use self::stream::{StreamReceiver, StreamSender};

pub struct SessionHandle {
    commands: mpsc::UnboundedSender<Command>,
    driver: JoinHandle<Result<(), ClientError>>,
    features: u64,
    services: Vec<u64>,
    draining: watch::Receiver<bool>,
}

impl SessionHandle {
    pub const fn features(&self) -> u64 {
        self.features
    }

    pub fn services(&self) -> &[u64] {
        &self.services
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

    pub async fn close(self) -> Result<(), ClientError> {
        let _ = self.commands.send(Command::Close);
        self.closed().await
    }

    pub async fn closed(self) -> Result<(), ClientError> {
        let Self {
            commands: _commands,
            driver,
            ..
        } = self;
        driver.await.unwrap_or(Err(ClientError::SessionClosed))
    }
}
