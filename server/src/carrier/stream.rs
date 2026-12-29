// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rin_core::{RecordLimits, RecordReassembler};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use crate::error::ServerError;

use super::{Outbound, READ_CHUNK_SIZE, Transport, transport_error};

pub(crate) struct StreamReceiver {
    reader: ReadHalf<Box<dyn Transport>>,
    reassembler: RecordReassembler,
    buffer: Vec<u8>,
    consumed: usize,
}

impl StreamReceiver {
    pub(super) fn new(
        reader: ReadHalf<Box<dyn Transport>>,
        reassembler: RecordReassembler,
    ) -> Self {
        Self {
            reader,
            reassembler,
            buffer: Vec::new(),
            consumed: 0,
        }
    }

    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ServerError> {
        loop {
            let mut input = &self.buffer[self.consumed..];
            let record = self.reassembler.next_record(&mut input)?;
            self.consumed = self.buffer.len() - input.len();
            if record.is_some() {
                return Ok(record);
            }
            self.buffer.clear();
            self.consumed = 0;
            self.buffer.reserve(READ_CHUNK_SIZE);
            let read = self
                .reader
                .read_buf(&mut self.buffer)
                .await
                .map_err(transport_error)?;
            if read == 0 {
                self.reassembler.finish()?;
                return Ok(None);
            }
        }
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.reassembler.set_limits(limits);
    }

    pub(super) fn reader(&mut self) -> &mut ReadHalf<Box<dyn Transport>> {
        &mut self.reader
    }
}

pub(super) async fn write_records(
    mut writer: WriteHalf<Box<dyn Transport>>,
    mut outbound: mpsc::Receiver<Outbound>,
) -> Result<(), ServerError> {
    while let Some(message) = outbound.recv().await {
        match message {
            Outbound::Record(record) => {
                writer.write_all(&record).await.map_err(transport_error)?;
                writer.flush().await.map_err(transport_error)?;
            }
            Outbound::Pong => {}
            Outbound::Close(_) => break,
        }
    }
    writer.shutdown().await.map_err(transport_error)
}
