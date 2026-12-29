// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use rin_core::{RecordLimits, RecordReassembler};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use crate::config::{Endpoint, Scheme};
use crate::error::ClientError;
use crate::tls::{Alpn, TlsClient, connect_plaintext};

use super::{
    CarrierReceiver, CarrierSender, Dialed, Outbound, READ_CHUNK_SIZE, SEND_QUEUE_DEPTH, Source,
    Transport,
};

pub(super) struct StreamReceiver {
    reader: ReadHalf<Box<dyn Transport>>,
    reassembler: RecordReassembler,
    buffer: Vec<u8>,
    consumed: usize,
}

impl StreamReceiver {
    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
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
                .map_err(ClientError::Transport)?;
            if read == 0 {
                self.reassembler.finish()?;
                return Ok(None);
            }
        }
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.reassembler.set_limits(limits);
    }
}

pub(super) async fn dial(endpoint: &Endpoint, tls: &TlsClient) -> Result<Dialed, ClientError> {
    let transport: Box<dyn Transport> = if endpoint.scheme() == Scheme::Tcp {
        Box::new(connect_plaintext(endpoint).await?)
    } else {
        Box::new(
            tls.connect(endpoint.host(), endpoint.port(), Alpn::Web)
                .await?,
        )
    };
    let (reader, writer) = tokio::io::split(transport);
    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    Ok(Dialed {
        sender: CarrierSender {
            queue,
            writer: tokio::spawn(write_records(writer, outbound)),
        },
        receiver: CarrierReceiver {
            source: Source::Stream(StreamReceiver {
                reader,
                reassembler: RecordReassembler::new(RecordLimits::default()),
                buffer: Vec::new(),
                consumed: 0,
            }),
        },
        cover: None,
        datagrams: None,
    })
}

async fn write_records(
    mut writer: WriteHalf<Box<dyn Transport>>,
    mut outbound: mpsc::Receiver<Outbound>,
) -> Result<(), ClientError> {
    while let Some(message) = outbound.recv().await {
        match message {
            Outbound::Record(record) => {
                writer
                    .write_all(&record)
                    .await
                    .map_err(ClientError::Transport)?;
                writer.flush().await.map_err(ClientError::Transport)?;
            }
            Outbound::Pong => {}
            Outbound::Close(_) => break,
        }
    }
    writer.shutdown().await.map_err(ClientError::Transport)
}
