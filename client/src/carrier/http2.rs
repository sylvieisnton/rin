// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::future::poll_fn;

use http2::client::SendRequest;
use http2::frame::{PseudoId, PseudoOrder, StreamDependency, StreamId};
use http2::{Reason, RecvStream, SendStream};
use hyper::body::Bytes;
use hyper::header::{CONTENT_ENCODING, CONTENT_LENGTH};
use hyper::{Request, StatusCode};
use rin_core::{CoverStep, RecordLimits, RecordReassembler};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_btls::SslStream;

use crate::browser;
use crate::config::{Config, Endpoint};
use crate::error::ClientError;
use crate::tls::{Alpn, TlsClient};

use super::{
    CarrierReceiver, CarrierSender, CoverRequest, Dialed, Outbound, SEND_QUEUE_DEPTH, Source,
    merge_headers, run_cover,
};

const ALPN_HTTP2: &[u8] = b"h2";
const UPLOAD_CONTENT_TYPE: &str = "application/octet-stream";

pub(super) struct Http2Receiver {
    body: RecvStream,
    reassembler: RecordReassembler,
    pending: Bytes,
}

impl Http2Receiver {
    pub(super) async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        loop {
            let mut input = &self.pending[..];
            let record = self.reassembler.next_record(&mut input)?;
            let consumed = self.pending.len() - input.len();
            drop(self.pending.split_to(consumed));
            if record.is_some() {
                return Ok(record);
            }
            let Some(chunk) = self.body.data().await else {
                self.reassembler.finish()?;
                return Ok(None);
            };
            let chunk = chunk?;
            self.body.flow_control().release_capacity(chunk.len())?;
            self.pending = chunk;
        }
    }

    pub(super) fn set_limits(&mut self, limits: RecordLimits) {
        self.reassembler.set_limits(limits);
    }
}

pub(crate) async fn handshake(
    stream: SslStream<TcpStream>,
) -> Result<SendRequest<Bytes>, ClientError> {
    let pseudo_order = PseudoOrder::builder()
        .push(PseudoId::Method)
        .push(PseudoId::Authority)
        .push(PseudoId::Scheme)
        .push(PseudoId::Path)
        .build();
    let (sender, connection) = http2::client::Builder::new()
        .header_table_size(browser::HTTP2_HEADER_TABLE_SIZE)
        .enable_push(false)
        .initial_window_size(browser::HTTP2_STREAM_WINDOW)
        .initial_connection_window_size(browser::HTTP2_CONNECTION_WINDOW)
        .max_header_list_size(browser::HTTP2_MAX_HEADER_LIST_SIZE)
        .headers_pseudo_order(pseudo_order)
        .headers_stream_dependency(StreamDependency::new(
            StreamId::ZERO,
            browser::HTTP2_FETCH_WEIGHT,
            true,
        ))
        .handshake::<_, Bytes>(stream)
        .await?;
    tokio::spawn(connection);
    Ok(sender)
}

pub(crate) fn fetch_headers(origin: &str, is_upload: bool) -> Vec<(String, String)> {
    let referer = format!("{origin}/");
    [
        Some(("sec-ch-ua-platform", browser::SEC_CH_UA_PLATFORM)),
        Some(("user-agent", browser::USER_AGENT)),
        Some(("sec-ch-ua", browser::SEC_CH_UA)),
        is_upload.then_some(("content-type", UPLOAD_CONTENT_TYPE)),
        Some(("sec-ch-ua-mobile", browser::SEC_CH_UA_MOBILE)),
        Some(("accept", "*/*")),
        is_upload.then_some(("origin", origin)),
        Some(("sec-fetch-site", "same-origin")),
        Some(("sec-fetch-mode", "cors")),
        Some(("sec-fetch-dest", "empty")),
        Some(("referer", referer.as_str())),
        Some(("accept-encoding", browser::ACCEPT_ENCODING)),
        Some(("accept-language", browser::ACCEPT_LANGUAGE)),
        Some(("priority", browser::FETCH_PRIORITY)),
    ]
    .into_iter()
    .flatten()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

pub(super) async fn dial(
    config: &Config,
    endpoint: &Endpoint,
    tls: &TlsClient,
) -> Result<Dialed, ClientError> {
    let stream = tls
        .connect(endpoint.host(), endpoint.port(), Alpn::Web)
        .await?;
    if stream.ssl().selected_alpn_protocol() != Some(ALPN_HTTP2) {
        return Err(ClientError::Http2Unavailable);
    }
    let sender = handshake(stream).await?;

    let origin = format!("https://{}", endpoint.authority());
    let mut headers = fetch_headers(&origin, true);
    if let Some(profile) = &config.profile {
        merge_headers(&mut headers, &profile.headers)?;
    }
    let request = headers
        .iter()
        .fold(
            Request::post(format!("{origin}{}", endpoint.path())),
            |request, (name, value)| request.header(name, value),
        )
        .body(())
        .map_err(|_| ClientError::InvalidRequest)?;

    let (response, mut upload) = sender.ready().await?.send_request(request, false)?;
    let response = response.await?;
    let status = response.status();
    let has_forbidden_header = response.headers().contains_key(CONTENT_LENGTH)
        || response.headers().contains_key(CONTENT_ENCODING);
    if status != StatusCode::OK || has_forbidden_header {
        upload.send_reset(Reason::CANCEL);
        return Err(ClientError::TunnelRejected {
            status: status.as_u16(),
        });
    }

    let cover = run_cover(
        config,
        CoverRequest {
            endpoint,
            alpn: "h2",
            method: "POST",
            subprotocol: None,
            headers: &headers,
        },
        CoverStep::HttpResponse,
    )?;

    let (queue, outbound) = mpsc::channel(SEND_QUEUE_DEPTH);
    Ok(Dialed {
        sender: CarrierSender {
            queue,
            writer: tokio::spawn(write_data(upload, outbound)),
        },
        receiver: CarrierReceiver {
            source: Source::Http2(Http2Receiver {
                body: response.into_body(),
                reassembler: RecordReassembler::new(RecordLimits::default()),
                pending: Bytes::new(),
            }),
        },
        cover,
        datagrams: None,
    })
}

async fn write_data(
    mut upload: SendStream<Bytes>,
    mut outbound: mpsc::Receiver<Outbound>,
) -> Result<(), ClientError> {
    while let Some(message) = outbound.recv().await {
        match message {
            Outbound::Record(record) => {
                let mut data = Bytes::from(record);
                while !data.is_empty() {
                    upload.reserve_capacity(data.len());
                    let capacity = poll_fn(|context| upload.poll_capacity(context))
                        .await
                        .ok_or(ClientError::CarrierClosed)??;
                    if capacity > 0 {
                        let chunk = data.split_to(capacity.min(data.len()));
                        upload.send_data(chunk, false)?;
                    }
                }
            }
            Outbound::Pong => {}
            Outbound::Close(_) => break,
        }
    }
    upload.send_data(Bytes::new(), true)?;
    Ok(())
}
