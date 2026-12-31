// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

pub(crate) mod http2;
mod stream;
pub(crate) mod webrtc;
pub(crate) mod websocket;
pub(crate) mod webtransport;

use std::io;
use std::time::Duration;

use rin_core::{CarrierError, RecordLimits, RecordReassembler, validate_message};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::error::ServerError;

pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_QUEUE_DEPTH: usize = 32;
const READ_CHUNK_SIZE: usize = 65_536;

pub(crate) trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

enum Outbound {
    Record(Vec<u8>),
    Pong,
    Close(Option<CarrierError>),
}

pub(crate) struct CarrierSender {
    queue: mpsc::Sender<Outbound>,
    writer: JoinHandle<Result<(), ServerError>>,
}

impl CarrierSender {
    pub(crate) async fn send(&self, record: Vec<u8>) -> Result<(), ServerError> {
        self.queue
            .send(Outbound::Record(record))
            .await
            .map_err(|_| ServerError::CarrierClosed)
    }

    pub(crate) fn reserve(&self) -> impl Future<Output = Result<SendPermit, ServerError>> + use<> {
        let queue = self.queue.clone();
        async move {
            queue
                .reserve_owned()
                .await
                .map(SendPermit)
                .map_err(|_| ServerError::CarrierClosed)
        }
    }

    pub(crate) async fn close(
        self,
        framing_error: Option<CarrierError>,
    ) -> Result<(), ServerError> {
        let Self { queue, mut writer } = self;
        let finished = timeout(CLOSE_TIMEOUT, async {
            let _ = queue.send(Outbound::Close(framing_error)).await;
            (&mut writer).await
        })
        .await;
        match finished {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(ServerError::CarrierClosed),
            Err(_) => {
                writer.abort();
                Err(ServerError::CarrierTimeout)
            }
        }
    }
}

pub(crate) struct SendPermit(mpsc::OwnedPermit<Outbound>);

impl SendPermit {
    pub(crate) fn send(self, record: Vec<u8>) {
        self.0.send(Outbound::Record(record));
    }
}

pub(crate) struct DatagramLink {
    pub(crate) sender: mpsc::Sender<Vec<u8>>,
    pub(crate) receiver: mpsc::Receiver<Vec<u8>>,
    pub(crate) send_limit: usize,
    pub(crate) receive_limit: u32,
}

pub(crate) struct MessageReceiver {
    messages: mpsc::Receiver<Vec<u8>>,
    limits: RecordLimits,
}

impl MessageReceiver {
    async fn receive(&mut self) -> Result<Option<Vec<u8>>, ServerError> {
        let Some(message) = self.messages.recv().await else {
            return Ok(None);
        };
        validate_message(&message, self.limits)?;
        Ok(Some(message))
    }
}

pub(crate) enum CarrierReceiver {
    Stream(stream::StreamReceiver),
    WebSocket(websocket::WebSocketReceiver),
    Message(MessageReceiver),
}

impl CarrierReceiver {
    pub(crate) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ServerError> {
        match self {
            Self::Stream(receiver) => receiver.receive().await,
            Self::WebSocket(receiver) => receiver.receive().await,
            Self::Message(receiver) => receiver.receive().await,
        }
    }

    pub(crate) fn set_limits(&mut self, limits: RecordLimits) {
        match self {
            Self::Stream(receiver) => receiver.set_limits(limits),
            Self::WebSocket(receiver) => receiver.set_limits(limits),
            Self::Message(receiver) => receiver.limits = limits,
        }
    }

    pub(crate) async fn drain(&mut self) {
        let discarded = async {
            match self {
                Self::Stream(receiver) => discard(receiver.reader()).await,
                Self::WebSocket(receiver) => discard(receiver.reader()).await,
                Self::Message(receiver) => while receiver.messages.recv().await.is_some() {},
            }
        };
        let _ = timeout(CLOSE_TIMEOUT, discarded).await;
    }
}

pub(crate) fn accept_stream(transport: Box<dyn Transport>) -> (CarrierSender, CarrierReceiver) {
    let (reader, writer) = tokio::io::split(transport);
    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let sender = CarrierSender {
        queue,
        writer: tokio::spawn(stream::write_records(writer, outbound)),
    };
    let receiver = CarrierReceiver::Stream(stream::StreamReceiver::new(
        reader,
        RecordReassembler::new(RecordLimits::default()),
    ));
    (sender, receiver)
}

pub(crate) fn accept_websocket(transport: Box<dyn Transport>) -> (CarrierSender, CarrierReceiver) {
    let (reader, writer) = tokio::io::split(transport);
    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let pong = websocket::PongSlot::default();
    let receiver = CarrierReceiver::WebSocket(websocket::WebSocketReceiver::new(
        reader,
        queue.downgrade(),
        pong.clone(),
    ));
    let sender = CarrierSender {
        queue,
        writer: tokio::spawn(websocket::write_frames(writer, outbound, pong)),
    };
    (sender, receiver)
}

fn transport_error(error: io::Error) -> ServerError {
    ServerError::Transport(error)
}

async fn discard(reader: &mut ReadHalf<Box<dyn Transport>>) {
    let mut buffer = vec![0; READ_CHUNK_SIZE];
    while let Ok(1..) = reader.read(&mut buffer).await {}
}
