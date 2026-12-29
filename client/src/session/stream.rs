// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::sync::{Arc, OnceLock};

use rin_core::{ErrorCode, StreamId};
use tokio::sync::{Semaphore, mpsc};

use crate::error::ClientError;

use super::driver::Command;

const SEND_BUDGET: u32 = 4_194_304;

#[derive(Debug, Clone, Copy)]
pub(super) enum Failure {
    Reset(ErrorCode),
    Draining,
    Closed,
}

pub(super) struct SendWindow {
    budget: Semaphore,
    failure: OnceLock<Failure>,
}

impl SendWindow {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            budget: Semaphore::new(SEND_BUDGET as usize),
            failure: OnceLock::new(),
        })
    }

    pub(super) fn fail(&self, failure: Failure) {
        let _ = self.failure.set(failure);
        self.budget.close();
    }

    async fn reserve(self: &Arc<Self>, length: usize) -> Result<Reservation, ClientError> {
        let permits = u32::try_from(length)
            .unwrap_or(SEND_BUDGET)
            .clamp(1, SEND_BUDGET);
        self.acquire(permits).await?;
        Ok(Reservation {
            window: Arc::clone(self),
            permits,
            released: false,
        })
    }

    async fn drained(&self) -> Result<(), ClientError> {
        self.acquire(SEND_BUDGET).await?;
        self.budget.add_permits(SEND_BUDGET as usize);
        Ok(())
    }

    async fn acquire(&self, permits: u32) -> Result<(), ClientError> {
        match self.budget.acquire_many(permits).await {
            Ok(permit) => {
                permit.forget();
                Ok(())
            }
            Err(_) => Err(match self.failure.get() {
                Some(Failure::Reset(code)) => ClientError::StreamReset { code: *code },
                Some(Failure::Draining) => ClientError::Draining,
                Some(Failure::Closed) | None => ClientError::SessionClosed,
            }),
        }
    }
}

pub(super) struct Reservation {
    window: Arc<SendWindow>,
    permits: u32,
    released: bool,
}

impl Reservation {
    pub(super) fn release(mut self) {
        self.released = true;
        self.window.budget.add_permits(self.permits as usize);
    }

    pub(super) fn fail(self, failure: Failure) {
        self.window.fail(failure);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.released {
            self.window.fail(Failure::Closed);
        }
    }
}

pub(super) enum Incoming {
    Data(Vec<u8>),
    Finished,
    Reset(ErrorCode),
}

pub struct StreamSender {
    stream_id: StreamId,
    commands: mpsc::UnboundedSender<Command>,
    window: Arc<SendWindow>,
    ended: bool,
}

impl StreamSender {
    pub(super) const fn new(
        stream_id: StreamId,
        commands: mpsc::UnboundedSender<Command>,
        window: Arc<SendWindow>,
    ) -> Self {
        Self {
            stream_id,
            commands,
            window,
            ended: false,
        }
    }

    pub const fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub async fn send(&mut self, data: Vec<u8>) -> Result<(), ClientError> {
        self.write(data, false).await
    }

    pub async fn finish(mut self) -> Result<(), ClientError> {
        self.ended = true;
        self.write(Vec::new(), true).await?;
        self.window.drained().await
    }

    pub fn reset(mut self, code: ErrorCode) {
        self.ended = true;
        let _ = self.commands.send(Command::Reset {
            stream_id: self.stream_id,
            code,
        });
    }

    async fn write(&mut self, data: Vec<u8>, fin: bool) -> Result<(), ClientError> {
        let reservation = self.window.reserve(data.len()).await?;
        self.commands
            .send(Command::Write {
                stream_id: self.stream_id,
                data,
                fin,
                reservation,
            })
            .map_err(|_| ClientError::SessionClosed)
    }
}

impl Drop for StreamSender {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.commands.send(Command::Reset {
                stream_id: self.stream_id,
                code: ErrorCode::NONE,
            });
        }
    }
}

pub struct StreamReceiver {
    stream_id: StreamId,
    commands: mpsc::UnboundedSender<Command>,
    incoming: mpsc::UnboundedReceiver<Incoming>,
    finished: bool,
    reset: Option<ErrorCode>,
    stop_code: ErrorCode,
}

impl StreamReceiver {
    pub(super) const fn new(
        stream_id: StreamId,
        commands: mpsc::UnboundedSender<Command>,
        incoming: mpsc::UnboundedReceiver<Incoming>,
    ) -> Self {
        Self {
            stream_id,
            commands,
            incoming,
            finished: false,
            reset: None,
            stop_code: ErrorCode::NONE,
        }
    }

    pub const fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if let Some(code) = self.reset {
            return Err(ClientError::StreamReset { code });
        }
        if self.finished {
            return Ok(None);
        }
        match self.incoming.recv().await {
            Some(Incoming::Data(data)) => {
                self.consumed(data.len());
                Ok(Some(data))
            }
            Some(Incoming::Finished) => {
                self.finished = true;
                Ok(None)
            }
            Some(Incoming::Reset(code)) => {
                self.reset = Some(code);
                Err(ClientError::StreamReset { code })
            }
            None => Err(ClientError::SessionClosed),
        }
    }

    pub fn stop(mut self, code: ErrorCode) {
        self.stop_code = code;
    }

    fn consumed(&self, length: usize) {
        let _ = self.commands.send(Command::Consumed {
            stream_id: self.stream_id,
            length: length as u64,
        });
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        self.incoming.close();
        let mut unread = 0;
        while let Ok(incoming) = self.incoming.try_recv() {
            match incoming {
                Incoming::Data(data) => unread += data.len(),
                Incoming::Finished | Incoming::Reset(_) => self.finished = true,
            }
        }
        if unread != 0 {
            self.consumed(unread);
        }
        if !self.finished && self.reset.is_none() {
            let _ = self.commands.send(Command::Stop {
                stream_id: self.stream_id,
                code: self.stop_code,
            });
        }
    }
}
