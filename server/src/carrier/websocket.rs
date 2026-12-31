// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use btls::sha::sha1;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{
    CONNECTION, HOST, HeaderName, HeaderValue, ORIGIN, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Version};
use rin_core::{
    CarrierError, RecordLimits, WebSocketMessageKind, validate_message, verify_message_kind,
    websocket_close_code,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use crate::error::ServerError;

use super::{Outbound, READ_CHUNK_SIZE, Transport, transport_error};

const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const PROTOCOL_VERSION: &[u8] = b"13";
const KEY_SIZE: usize = 16;
const MASK_SIZE: usize = 4;
const MASK_BLOCK_SIZE: usize = 32;
const MAX_FRAME_HEADER_SIZE: usize = 10;
const MAX_CONTROL_PAYLOAD: usize = 125;

const FINAL_BIT: u8 = 0x80;
const RESERVED_BITS: u8 = 0x70;
const OPCODE_BITS: u8 = 0x0f;
const MASK_BIT: u8 = 0x80;
const LENGTH_BITS: u8 = 0x7f;
const LENGTH_U16: u8 = 126;
const LENGTH_U64: u8 = 127;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

pub(super) type PongSlot = Arc<Mutex<Option<Vec<u8>>>>;

pub(crate) struct Upgrade<'a> {
    accept: String,
    pub(crate) protocols: Vec<&'a str>,
    pub(crate) origin: Option<&'a str>,
}

impl<'a> Upgrade<'a> {
    pub(crate) fn parse<B>(request: &'a Request<B>) -> Option<Self> {
        let headers = request.headers();
        if request.method() != Method::GET
            || request.version() != Version::HTTP_11
            || single(headers, HOST)?.is_none()
            || !has_token(headers, UPGRADE, "websocket")
            || !has_token(headers, CONNECTION, "upgrade")
            || single(headers, SEC_WEBSOCKET_VERSION)??.as_bytes() != PROTOCOL_VERSION
        {
            return None;
        }
        let key = single(headers, SEC_WEBSOCKET_KEY)??.as_bytes();
        if STANDARD.decode(key).ok()?.len() != KEY_SIZE {
            return None;
        }
        let protocols = headers
            .get_all(SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .map(|value| value.to_str().ok())
            .collect::<Option<Vec<_>>>()?;
        let origin = match single(headers, ORIGIN)? {
            Some(value) => Some(value.to_str().ok()?),
            None => None,
        };
        let mut input = key.to_vec();
        input.extend_from_slice(ACCEPT_GUID.as_bytes());
        Some(Self {
            accept: STANDARD.encode(sha1(&input)),
            protocols,
            origin,
        })
    }

    pub(crate) fn response(&self, subprotocol: &str) -> Option<Response<Full<Bytes>>> {
        let accept = HeaderValue::from_str(&self.accept).ok()?;
        let subprotocol = HeaderValue::from_str(subprotocol).ok()?;
        let mut response = Response::new(Full::default());
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let headers = response.headers_mut();
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
        headers.insert(SEC_WEBSOCKET_PROTOCOL, subprotocol);
        Some(response)
    }
}

fn single(headers: &HeaderMap, name: HeaderName) -> Option<Option<&HeaderValue>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    values.next().is_none().then_some(first)
}

fn has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

struct Frame {
    is_final: bool,
    opcode: u8,
    payload: Vec<u8>,
}

pub(crate) struct WebSocketReceiver {
    reader: ReadHalf<Box<dyn Transport>>,
    queue: mpsc::WeakSender<Outbound>,
    limits: RecordLimits,
    buffer: Vec<u8>,
    consumed: usize,
    message: Option<Vec<u8>>,
    pong: PongSlot,
    closed: bool,
}

impl WebSocketReceiver {
    pub(super) fn new(
        reader: ReadHalf<Box<dyn Transport>>,
        queue: mpsc::WeakSender<Outbound>,
        pong: PongSlot,
    ) -> Self {
        Self {
            reader,
            queue,
            limits: RecordLimits::default(),
            buffer: Vec::new(),
            consumed: 0,
            message: None,
            pong,
            closed: false,
        }
    }

    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ServerError> {
        let result = self.advance().await;
        if result.is_err() && !self.closed {
            self.closed = true;
            self.enqueue(Outbound::Close(Some(CarrierError::Failed)));
        }
        result
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.limits = limits;
    }

    pub(super) fn reader(&mut self) -> &mut ReadHalf<Box<dyn Transport>> {
        &mut self.reader
    }

    async fn advance(&mut self) -> Result<Option<Vec<u8>>, ServerError> {
        loop {
            if self.closed {
                return Ok(None);
            }
            let Some(frame) = self.parse_frame()? else {
                self.buffer.drain(..self.consumed);
                self.consumed = 0;
                self.buffer.reserve(READ_CHUNK_SIZE);
                let read = self
                    .reader
                    .read_buf(&mut self.buffer)
                    .await
                    .map_err(transport_error)?;
                if read == 0 {
                    return Err(ServerError::CarrierClosed);
                }
                continue;
            };
            match frame.opcode {
                OPCODE_PING => {
                    *self.pong.lock().unwrap_or_else(PoisonError::into_inner) = Some(frame.payload);
                    self.enqueue(Outbound::Pong);
                }
                OPCODE_PONG => {}
                OPCODE_CLOSE => {
                    self.closed = true;
                    self.enqueue(Outbound::Close(None));
                }
                opcode => {
                    if let Some(message) = self.collect(opcode, frame.is_final, frame.payload)? {
                        validate_message(&message, self.limits)?;
                        return Ok(Some(message));
                    }
                }
            }
        }
    }

    fn enqueue(&self, message: Outbound) {
        if let Some(queue) = self.queue.upgrade() {
            let _ = queue.try_send(message);
        }
    }

    fn collect(
        &mut self,
        opcode: u8,
        is_final: bool,
        payload: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, ServerError> {
        let message = match (opcode, self.message.take()) {
            (OPCODE_BINARY, None) => payload,
            (OPCODE_CONTINUATION, Some(mut message)) => {
                self.limits
                    .check_message_size(message.len().saturating_add(payload.len()))?;
                message.extend_from_slice(&payload);
                message
            }
            (OPCODE_TEXT, None) => {
                verify_message_kind(WebSocketMessageKind::Text)
                    .map_err(|_| ServerError::WebSocketFrame)?;
                return Err(ServerError::WebSocketFrame);
            }
            _ => return Err(ServerError::WebSocketFrame),
        };
        if is_final {
            return Ok(Some(message));
        }
        self.message = Some(message);
        Ok(None)
    }

    fn parse_frame(&mut self) -> Result<Option<Frame>, ServerError> {
        let unparsed = &self.buffer[self.consumed..];
        let [first, second, rest @ ..] = unparsed else {
            return Ok(None);
        };
        let (first, second) = (*first, *second);
        if first & RESERVED_BITS != 0 || second & MASK_BIT == 0 {
            return Err(ServerError::WebSocketFrame);
        }
        let (length, extended) = match second & LENGTH_BITS {
            LENGTH_U16 => {
                let Some(bytes) = rest.first_chunk::<2>() else {
                    return Ok(None);
                };
                let length = u64::from(u16::from_be_bytes(*bytes));
                if length < u64::from(LENGTH_U16) {
                    return Err(ServerError::WebSocketFrame);
                }
                (length, 2)
            }
            LENGTH_U64 => {
                let Some(bytes) = rest.first_chunk::<8>() else {
                    return Ok(None);
                };
                let length = u64::from_be_bytes(*bytes);
                if length <= u64::from(u16::MAX) || length >> 63 != 0 {
                    return Err(ServerError::WebSocketFrame);
                }
                (length, 8)
            }
            length => (u64::from(length), 0),
        };
        let is_final = first & FINAL_BIT != 0;
        let opcode = first & OPCODE_BITS;
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        match opcode {
            OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG => {
                if !is_final || length > MAX_CONTROL_PAYLOAD {
                    return Err(ServerError::WebSocketFrame);
                }
            }
            OPCODE_BINARY | OPCODE_CONTINUATION => {
                self.limits.check_message_size(length)?;
            }
            OPCODE_TEXT => {
                verify_message_kind(WebSocketMessageKind::Text)
                    .map_err(|_| ServerError::WebSocketFrame)?;
                return Err(ServerError::WebSocketFrame);
            }
            _ => return Err(ServerError::WebSocketFrame),
        }
        let header = 2 + extended + MASK_SIZE;
        let (Some(mask), Some(payload)) = (
            unparsed
                .get(2 + extended..)
                .and_then(<[u8]>::first_chunk::<MASK_SIZE>),
            unparsed.get(header..header.saturating_add(length)),
        ) else {
            return Ok(None);
        };
        let mask = *mask;
        let mut payload = payload.to_vec();
        apply_mask(&mut payload, mask);
        self.consumed += header + length;
        Ok(Some(Frame {
            is_final,
            opcode,
            payload,
        }))
    }
}

pub(super) async fn write_frames(
    mut writer: WriteHalf<Box<dyn Transport>>,
    mut outbound: mpsc::Receiver<Outbound>,
    pong: PongSlot,
) -> Result<(), ServerError> {
    while let Some(message) = outbound.recv().await {
        let pending = pong.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(payload) = pending {
            write_frame(&mut writer, OPCODE_PONG, &payload).await?;
        }
        match message {
            Outbound::Record(record) => write_frame(&mut writer, OPCODE_BINARY, &record).await?,
            Outbound::Pong => {}
            Outbound::Close(framing_error) => {
                let code = websocket_close_code(framing_error).to_be_bytes();
                write_frame(&mut writer, OPCODE_CLOSE, &code).await?;
                break;
            }
        }
    }
    writer.shutdown().await.map_err(transport_error)
}

fn apply_mask(payload: &mut [u8], mask: [u8; MASK_SIZE]) {
    let wide: [u8; MASK_BLOCK_SIZE] = std::array::from_fn(|index| mask[index % MASK_SIZE]);
    let (blocks, remainder) = payload.as_chunks_mut::<MASK_BLOCK_SIZE>();
    for block in blocks {
        for (byte, key) in block.iter_mut().zip(wide) {
            *byte ^= key;
        }
    }
    for (byte, key) in remainder.iter_mut().zip(wide) {
        *byte ^= key;
    }
}

async fn write_frame(
    writer: &mut WriteHalf<Box<dyn Transport>>,
    opcode: u8,
    payload: &[u8],
) -> Result<(), ServerError> {
    let mut frame = Vec::with_capacity(MAX_FRAME_HEADER_SIZE + payload.len());
    frame.push(FINAL_BIT | opcode);
    match (u8::try_from(payload.len()), u16::try_from(payload.len())) {
        (Ok(length), _) if length < LENGTH_U16 => frame.push(length),
        (_, Ok(length)) => {
            frame.push(LENGTH_U16);
            frame.extend_from_slice(&length.to_be_bytes());
        }
        _ => {
            frame.push(LENGTH_U64);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await.map_err(transport_error)?;
    writer.flush().await.map_err(transport_error)
}
