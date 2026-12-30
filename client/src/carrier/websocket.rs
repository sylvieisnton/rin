// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use btls::rand::rand_bytes;
use btls::sha::sha1;
use rin_core::{
    CarrierError, CoverStep, DEFAULT_SUBPROTOCOL, RecordLimits, SubprotocolPolicy,
    WebSocketMessageKind, validate_message, verify_extensions, verify_message_kind,
    websocket_close_code,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use crate::browser;
use crate::config::{Config, Endpoint, Scheme};
use crate::error::ClientError;
use crate::tls::{Alpn, TlsClient, connect_plaintext};

use super::{
    CarrierReceiver, CarrierSender, CoverRequest, Dialed, Outbound, READ_CHUNK_SIZE,
    SEND_QUEUE_DEPTH, Source, Transport, merge_headers, run_cover,
};

const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_RESPONSE_HEAD_SIZE: usize = 16_384;
const MAX_RESPONSE_HEADERS: usize = 64;
const KEY_SIZE: usize = 16;
const MASK_SIZE: usize = 4;
const MASK_BLOCK_SIZE: usize = 32;
const MAX_FRAME_HEADER_SIZE: usize = 14;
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

type PongSlot = Arc<Mutex<Option<Vec<u8>>>>;

struct Frame {
    is_final: bool,
    opcode: u8,
    payload: Vec<u8>,
}

pub(super) struct WebSocketReceiver {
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
    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        let result = self.advance().await;
        if result.is_err() && !self.closed {
            self.closed = true;
            if let Some(queue) = self.queue.upgrade() {
                let _ = queue.try_send(Outbound::Close(Some(CarrierError::Failed)));
            }
        }
        result
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.limits = limits;
    }

    async fn advance(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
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
                    .map_err(ClientError::Transport)?;
                if read == 0 {
                    return Err(ClientError::CarrierClosed);
                }
                continue;
            };
            match frame.opcode {
                OPCODE_PING => self.schedule_pong(frame.payload),
                OPCODE_PONG => {}
                OPCODE_CLOSE => {
                    self.closed = true;
                    if let Some(queue) = self.queue.upgrade() {
                        let _ = queue.try_send(Outbound::Close(None));
                    }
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

    fn schedule_pong(&self, payload: Vec<u8>) {
        *self.pong.lock().unwrap_or_else(PoisonError::into_inner) = Some(payload);
        if let Some(queue) = self.queue.upgrade() {
            let _ = queue.try_send(Outbound::Pong);
        }
    }

    fn collect(
        &mut self,
        opcode: u8,
        is_final: bool,
        payload: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        let message = match (opcode, self.message.take()) {
            (OPCODE_BINARY, None) => payload,
            (OPCODE_CONTINUATION, Some(mut message)) => {
                self.limits
                    .check_message_size(message.len().saturating_add(payload.len()))?;
                message.extend_from_slice(&payload);
                message
            }
            (OPCODE_TEXT, None) => {
                verify_message_kind(WebSocketMessageKind::Text)?;
                return Err(ClientError::WebSocketFrame);
            }
            _ => return Err(ClientError::WebSocketFrame),
        };
        if is_final {
            return Ok(Some(message));
        }
        self.message = Some(message);
        Ok(None)
    }

    fn parse_frame(&mut self) -> Result<Option<Frame>, ClientError> {
        let unparsed = &self.buffer[self.consumed..];
        let [first, second, rest @ ..] = unparsed else {
            return Ok(None);
        };
        let (first, second) = (*first, *second);
        if first & RESERVED_BITS != 0 || second & MASK_BIT != 0 {
            return Err(ClientError::WebSocketFrame);
        }
        let (length, extended) = match second & LENGTH_BITS {
            LENGTH_U16 => {
                let Some(bytes) = rest.first_chunk::<2>() else {
                    return Ok(None);
                };
                let length = u64::from(u16::from_be_bytes(*bytes));
                if length < u64::from(LENGTH_U16) {
                    return Err(ClientError::WebSocketFrame);
                }
                (length, 2)
            }
            LENGTH_U64 => {
                let Some(bytes) = rest.first_chunk::<8>() else {
                    return Ok(None);
                };
                let length = u64::from_be_bytes(*bytes);
                if length <= u64::from(u16::MAX) {
                    return Err(ClientError::WebSocketFrame);
                }
                (length, 8)
            }
            length => (u64::from(length), 0),
        };
        let is_final = first & FINAL_BIT != 0;
        let opcode = first & OPCODE_BITS;
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if matches!(opcode, OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG) {
            if !is_final || length > MAX_CONTROL_PAYLOAD {
                return Err(ClientError::WebSocketFrame);
            }
        } else {
            self.limits.check_message_size(length)?;
        }
        let header = 2 + extended;
        let Some(payload) = unparsed.get(header..header + length) else {
            return Ok(None);
        };
        let payload = payload.to_vec();
        self.consumed += header + length;
        Ok(Some(Frame {
            is_final,
            opcode,
            payload,
        }))
    }
}

pub(super) async fn dial(
    config: &Config,
    endpoint: &Endpoint,
    subprotocol: Option<&str>,
    tls: &TlsClient,
) -> Result<Dialed, ClientError> {
    let (mut transport, alpn, origin_scheme): (Box<dyn Transport>, _, _) =
        if endpoint.scheme() == Scheme::Ws {
            (
                Box::new(connect_plaintext(endpoint).await?),
                Vec::new(),
                "http",
            )
        } else {
            let stream = tls
                .connect(endpoint.host(), endpoint.port(), Alpn::WebSocket)
                .await?;
            let alpn = stream
                .ssl()
                .selected_alpn_protocol()
                .unwrap_or_default()
                .to_vec();
            (Box::new(stream), alpn, "https")
        };

    let token = subprotocol.unwrap_or(DEFAULT_SUBPROTOCOL);
    let policy = SubprotocolPolicy::new(token)?;
    let mut nonce = [0; KEY_SIZE];
    rand_bytes(&mut nonce)?;
    let key = STANDARD.encode(nonce);
    let headers = upgrade_headers(config, endpoint, origin_scheme, &key, token)?;

    let mut request = format!("GET {} HTTP/1.1\r\n", endpoint.path());
    for (name, value) in &headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    transport
        .write_all(request.as_bytes())
        .await
        .map_err(ClientError::Transport)?;
    transport.flush().await.map_err(ClientError::Transport)?;
    let buffer = read_upgrade(&mut transport, &policy, &key).await?;

    let cover = run_cover(
        config,
        CoverRequest {
            endpoint,
            alpn: &String::from_utf8_lossy(&alpn),
            method: "GET",
            subprotocol,
            headers: &headers,
        },
        CoverStep::WebSocketUpgrade { subprotocol: token },
    )?;

    let (reader, writer) = tokio::io::split(transport);
    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    let pong = PongSlot::default();
    let receiver = WebSocketReceiver {
        reader,
        queue: queue.downgrade(),
        limits: RecordLimits::default(),
        buffer,
        consumed: 0,
        message: None,
        pong: Arc::clone(&pong),
        closed: false,
    };
    Ok(Dialed {
        sender: CarrierSender {
            queue,
            writer: tokio::spawn(write_frames(writer, outbound, pong)),
        },
        receiver: CarrierReceiver {
            source: Source::WebSocket(receiver),
        },
        cover,
        datagrams: None,
    })
}

fn upgrade_headers(
    config: &Config,
    endpoint: &Endpoint,
    origin_scheme: &str,
    key: &str,
    subprotocol: &str,
) -> Result<Vec<(String, String)>, ClientError> {
    let authority = endpoint.authority();
    let origin = format!("{origin_scheme}://{authority}");
    let mut headers: Vec<(String, String)> = [
        ("Host", authority.as_str()),
        ("Connection", "Upgrade"),
        ("Pragma", "no-cache"),
        ("Cache-Control", "no-cache"),
        ("User-Agent", browser::USER_AGENT),
        ("Upgrade", "websocket"),
        ("Origin", origin.as_str()),
        ("Sec-WebSocket-Version", "13"),
        ("Accept-Encoding", browser::ACCEPT_ENCODING),
        ("Accept-Language", browser::ACCEPT_LANGUAGE),
        ("Sec-WebSocket-Key", key),
        ("Sec-WebSocket-Extensions", browser::WEBSOCKET_EXTENSIONS),
        ("Sec-WebSocket-Protocol", subprotocol),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    if let Some(profile) = &config.profile {
        merge_headers(&mut headers, &profile.headers)?;
    }
    Ok(headers)
}

async fn read_upgrade(
    transport: &mut Box<dyn Transport>,
    policy: &SubprotocolPolicy,
    key: &str,
) -> Result<Vec<u8>, ClientError> {
    let mut buffer = Vec::new();
    loop {
        if buffer.len() >= MAX_RESPONSE_HEAD_SIZE {
            return Err(ClientError::InvalidUpgrade);
        }
        buffer.reserve(READ_CHUNK_SIZE);
        let read = transport
            .read_buf(&mut buffer)
            .await
            .map_err(ClientError::Transport)?;
        if read == 0 {
            return Err(ClientError::CarrierClosed);
        }

        let mut headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        let status = response
            .parse(&buffer)
            .map_err(|_| ClientError::InvalidUpgrade)?;
        let httparse::Status::Complete(head_size) = status else {
            continue;
        };
        if head_size > MAX_RESPONSE_HEAD_SIZE {
            return Err(ClientError::InvalidUpgrade);
        }
        verify_upgrade(&response, policy, key)?;
        return Ok(buffer.split_off(head_size));
    }
}

fn verify_upgrade(
    response: &httparse::Response<'_, '_>,
    policy: &SubprotocolPolicy,
    key: &str,
) -> Result<(), ClientError> {
    match response.code {
        Some(101) => {}
        Some(status) => return Err(ClientError::UpgradeRejected { status }),
        None => return Err(ClientError::InvalidUpgrade),
    }
    let values = |wanted: &'static str| {
        response
            .headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(wanted))
            .map(|header| str::from_utf8(header.value).map(str::trim))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ClientError::InvalidUpgrade)
    };

    let accept = STANDARD.encode(sha1(format!("{key}{ACCEPT_GUID}").as_bytes()));
    let upgraded = values("upgrade")?
        .iter()
        .any(|value| value.eq_ignore_ascii_case("websocket"))
        && values("connection")?
            .iter()
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"));
    if !upgraded || values("sec-websocket-accept")? != [accept.as_str()] {
        return Err(ClientError::InvalidUpgrade);
    }
    verify_extensions(values("sec-websocket-extensions")?)?;
    match values("sec-websocket-protocol")?.as_slice() {
        [selected] => policy.verify_selected(Some(selected))?,
        _ => policy.verify_selected(None)?,
    }
    Ok(())
}

async fn write_frames(
    mut writer: WriteHalf<Box<dyn Transport>>,
    mut outbound: mpsc::Receiver<Outbound>,
    pong: PongSlot,
) -> Result<(), ClientError> {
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
                return write_frame(&mut writer, OPCODE_CLOSE, &code).await;
            }
        }
    }
    Ok(())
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
) -> Result<(), ClientError> {
    let mut mask = [0; MASK_SIZE];
    rand_bytes(&mut mask)?;

    let mut frame = Vec::with_capacity(MAX_FRAME_HEADER_SIZE + payload.len());
    frame.push(FINAL_BIT | opcode);
    match (u8::try_from(payload.len()), u16::try_from(payload.len())) {
        (Ok(length), _) if length < LENGTH_U16 => frame.push(MASK_BIT | length),
        (_, Ok(length)) => {
            frame.push(MASK_BIT | LENGTH_U16);
            frame.extend_from_slice(&length.to_be_bytes());
        }
        _ => {
            frame.push(MASK_BIT | LENGTH_U64);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(&mask);
    let start = frame.len();
    frame.extend_from_slice(payload);
    apply_mask(&mut frame[start..], mask);

    writer
        .write_all(&frame)
        .await
        .map_err(ClientError::Transport)?;
    writer.flush().await.map_err(ClientError::Transport)
}
