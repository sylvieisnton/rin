// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use hyper::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING};
use hyper::{Response, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ClientError;

const MAX_HEAD_SIZE: usize = 65_536;
const MAX_HEADERS: usize = 100;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_CHUNK_LINE_SIZE: usize = 4096;
const READ_CHUNK_SIZE: usize = 4096;
const CHUNKED: &[u8] = b"chunked";
const LINE_END: &[u8] = b"\r\n";
const CLIENT_HINT_PREFIX: &str = "sec-ch-ua";
const SCRIPT_HEADER: &str = "content-type";
const HTTP2_ONLY_HEADER: &str = "priority";

enum Framing {
    Length(u64),
    Chunked,
    Close,
}

struct Head {
    status: StatusCode,
    headers: HeaderMap,
    size: usize,
}

pub(crate) struct Body<S> {
    stream: S,
    buffer: Vec<u8>,
    framing: Framing,
}

impl<S: AsyncRead + Unpin> Body<S> {
    pub(crate) async fn read(mut self, limit: usize) -> Result<Vec<u8>, ClientError> {
        match self.framing {
            Framing::Length(length) => {
                let length = usize::try_from(length)
                    .ok()
                    .filter(|&length| length <= limit)
                    .ok_or(ClientError::InvalidHttpResponse)?;
                while self.buffer.len() < length {
                    self.fill_required().await?;
                }
                self.buffer.truncate(length);
                Ok(self.buffer)
            }
            Framing::Chunked => self.read_chunked(limit).await,
            Framing::Close => {
                while self.buffer.len() <= limit {
                    if self.fill().await? == 0 {
                        return Ok(self.buffer);
                    }
                }
                Err(ClientError::InvalidHttpResponse)
            }
        }
    }

    async fn read_chunked(mut self, limit: usize) -> Result<Vec<u8>, ClientError> {
        let mut contents = Vec::new();
        loop {
            let (start, size) = match httparse::parse_chunk_size(&self.buffer) {
                Ok(httparse::Status::Complete(parsed)) if parsed.0 <= MAX_CHUNK_LINE_SIZE => parsed,
                Ok(httparse::Status::Partial) if self.buffer.len() <= MAX_CHUNK_LINE_SIZE => {
                    self.fill_required().await?;
                    continue;
                }
                _ => return Err(ClientError::InvalidHttpResponse),
            };
            if size == 0 {
                self.buffer.drain(..start);
                loop {
                    let mut trailers = [httparse::EMPTY_HEADER; MAX_HEADERS];
                    match httparse::parse_headers(&self.buffer, &mut trailers) {
                        Ok(httparse::Status::Complete((size, _))) if size <= MAX_HEAD_SIZE => {
                            return Ok(contents);
                        }
                        Ok(httparse::Status::Partial) if self.buffer.len() < MAX_HEAD_SIZE => {
                            self.fill_required().await?;
                        }
                        _ => return Err(ClientError::InvalidHttpResponse),
                    }
                }
            }
            let size = usize::try_from(size)
                .ok()
                .filter(|&size| size <= limit - contents.len())
                .ok_or(ClientError::InvalidHttpResponse)?;
            let end = start + size;
            let next = end + LINE_END.len();
            while self.buffer.len() < next {
                self.fill_required().await?;
            }
            if &self.buffer[end..next] != LINE_END {
                return Err(ClientError::InvalidHttpResponse);
            }
            contents.extend_from_slice(&self.buffer[start..end]);
            self.buffer.drain(..next);
        }
    }

    async fn fill(&mut self) -> Result<usize, ClientError> {
        self.buffer.reserve(READ_CHUNK_SIZE);
        self.stream
            .read_buf(&mut self.buffer)
            .await
            .map_err(ClientError::Transport)
    }

    async fn fill_required(&mut self) -> Result<(), ClientError> {
        if self.fill().await? == 0 {
            return Err(ClientError::InvalidHttpResponse);
        }
        Ok(())
    }
}

pub(crate) async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    content: Option<&[u8]>,
) -> Result<Response<Body<S>>, ClientError> {
    let request = encode_request(authority, path, headers, content)?;
    stream
        .write_all(&request)
        .await
        .map_err(ClientError::Transport)?;
    stream.flush().await.map_err(ClientError::Transport)?;

    let mut body = Body {
        stream,
        buffer: Vec::new(),
        framing: Framing::Close,
    };
    let mut interim_responses = 0;
    let head = loop {
        let Some(head) = parse_head(&body.buffer)? else {
            if body.buffer.len() >= MAX_HEAD_SIZE {
                return Err(ClientError::InvalidHttpResponse);
            }
            body.fill_required().await?;
            continue;
        };
        if head.size > MAX_HEAD_SIZE {
            return Err(ClientError::InvalidHttpResponse);
        }
        body.buffer.drain(..head.size);
        if !head.status.is_informational() {
            break head;
        }
        interim_responses += 1;
        if head.status == StatusCode::SWITCHING_PROTOCOLS
            || interim_responses > MAX_INTERIM_RESPONSES
        {
            return Err(ClientError::InvalidHttpResponse);
        }
    };
    body.framing = framing(head.status, &head.headers)?;

    let mut response = Response::new(body);
    *response.status_mut() = head.status;
    *response.headers_mut() = head.headers;
    Ok(response)
}

fn encode_request(
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    content: Option<&[u8]>,
) -> Result<Vec<u8>, ClientError> {
    if !path.starts_with('/')
        || path.parse::<Uri>().is_err()
        || HeaderValue::from_str(authority).is_err()
    {
        return Err(ClientError::InvalidRequest);
    }
    let method = if content.is_some() { "POST" } else { "GET" };
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n");
    if let Some(content) = content {
        head.push_str(&format!("Content-Length: {}\r\n", content.len()));
    }
    for (name, value) in headers {
        if name == HTTP2_ONLY_HEADER {
            continue;
        }
        if HeaderName::from_bytes(name.as_bytes()).is_err() || HeaderValue::from_str(value).is_err()
        {
            return Err(ClientError::InvalidRequest);
        }
        head.push_str(&format!("{}: {value}\r\n", wire_name(name)));
    }
    head.push_str("\r\n");

    let mut request = head.into_bytes();
    request.extend_from_slice(content.unwrap_or_default());
    Ok(request)
}

fn wire_name(name: &str) -> String {
    if name.starts_with(CLIENT_HINT_PREFIX) || name == SCRIPT_HEADER {
        return name.to_owned();
    }
    let mut starts_word = true;
    name.chars()
        .map(|character| {
            let cased = if starts_word {
                character.to_ascii_uppercase()
            } else {
                character
            };
            starts_word = character == '-';
            cased
        })
        .collect()
}

fn parse_head(input: &[u8]) -> Result<Option<Head>, ClientError> {
    let mut parsed = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut parsed);
    let size = match response.parse(input) {
        Ok(httparse::Status::Complete(size)) => size,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(ClientError::InvalidHttpResponse),
    };
    let status = response
        .code
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or(ClientError::InvalidHttpResponse)?;
    let mut headers = HeaderMap::new();
    for header in response.headers.iter() {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| ClientError::InvalidHttpResponse)?;
        let value =
            HeaderValue::from_bytes(header.value).map_err(|_| ClientError::InvalidHttpResponse)?;
        headers.append(name, value);
    }
    Ok(Some(Head {
        status,
        headers,
        size,
    }))
}

fn framing(status: StatusCode, headers: &HeaderMap) -> Result<Framing, ClientError> {
    if matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) {
        return Ok(Framing::Length(0));
    }
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    if let Some(coding) = codings.next() {
        let is_chunked =
            coding.as_bytes().eq_ignore_ascii_case(CHUNKED) && codings.next().is_none();
        if !is_chunked || lengths.next().is_some() {
            return Err(ClientError::InvalidHttpResponse);
        }
        return Ok(Framing::Chunked);
    }
    let Some(first) = lengths.next() else {
        return Ok(Framing::Close);
    };
    if lengths.any(|other| other != first) {
        return Err(ClientError::InvalidHttpResponse);
    }
    first
        .to_str()
        .ok()
        .filter(|length| length.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|length| length.parse().ok())
        .map(Framing::Length)
        .ok_or(ClientError::InvalidHttpResponse)
}
