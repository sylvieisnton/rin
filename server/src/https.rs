// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use btls::ssl::NameType;
use http_body_util::{BodyExt, Full, Limited};
use http2::RecvStream;
use http2::server::SendResponse;
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rin_core::ProfilePolicy;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_btls::SslStream;

use crate::camouflage::{Post, SDP_CONTENT_TYPE};
use crate::carrier::http2::Http2Stream;
use crate::carrier::webrtc::MAX_OFFER_SIZE;
use crate::carrier::{CLOSE_TIMEOUT, accept_stream, accept_websocket};
use crate::error::ServerError;
use crate::listener::{CONNECTION_TIMEOUT, HEADER_TIMEOUT, Shared};
use crate::rtc::Rejection;
use crate::worker::Dispatch;

const ALPN_HTTP2: &[u8] = b"h2";
const MAX_REQUEST_BUFFER: usize = 16_384;
const MAX_HEADER_LIST_SIZE: u32 = 16_384;
const MAX_CONCURRENT_STREAMS: u32 = 16;
const HTTP2_WINDOW: u32 = 1 << 20;

struct Tunnel {
    transport: Http2Stream,
    profile: ProfilePolicy,
}

pub(crate) async fn serve(
    stream: TcpStream,
    address: IpAddr,
    dispatch: Arc<Dispatch>,
    mut stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let stream = tokio::select! {
        accepted = dispatch.shared.tls.accept(stream) => accepted?,
        _ = stopping.changed() => return Ok(()),
    };
    let server_name = stream
        .ssl()
        .servername(NameType::HOST_NAME)
        .map(str::to_owned);
    if stream.ssl().selected_alpn_protocol() == Some(ALPN_HTTP2) {
        return serve_http2(stream, server_name.as_deref(), address, &dispatch, stopping).await;
    }
    serve_http1(stream, server_name.as_deref(), address, &dispatch, stopping).await
}

async fn serve_http1(
    stream: SslStream<TcpStream>,
    server_name: Option<&str>,
    address: IpAddr,
    dispatch: &Dispatch,
    mut stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let shared = &dispatch.shared;
    let shutdown = stopping.clone();
    let accepted = Arc::new(Mutex::new(None));
    let exchange = async {
        let alpn =
            String::from_utf8_lossy(stream.ssl().selected_alpn_protocol().unwrap_or_default())
                .into_owned();
        let alpn = alpn.as_str();
        let accepted = &accepted;
        let service = service_fn(move |mut request: Request<Incoming>| async move {
            if shared.camouflage.signals(&request) {
                let offer = Limited::new(request.into_body(), MAX_OFFER_SIZE)
                    .collect()
                    .await;
                let answer = match offer {
                    Ok(offer) => dispatch.offer(&offer.to_bytes(), address).await,
                    Err(_) => Err(Rejection::Invalid),
                };
                return Ok::<_, Infallible>(signaling_response(answer).map(Full::new));
            }
            let upgrade = shared.camouflage.upgrade(&request, server_name, alpn);
            let response = match upgrade {
                Some(upgrade) => {
                    *accepted.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some((hyper::upgrade::on(&mut request), upgrade.profile));
                    upgrade.response
                }
                None => shared.publisher.respond(&request).map(Full::new),
            };
            Ok(response)
        });
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(MAX_REQUEST_BUFFER)
            .title_case_headers(true)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
        Ok::<_, ServerError>(())
    };
    tokio::select! {
        result = timeout(CONNECTION_TIMEOUT, exchange) => {
            result.map_err(|_| ServerError::HandshakeTimeout)??;
        }
        _ = stopping.changed() => return Ok(()),
    }

    let upgrade = accepted
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some((upgrade, profile)) = upgrade else {
        return Ok(());
    };
    let upgraded = timeout(HEADER_TIMEOUT, upgrade)
        .await
        .map_err(|_| ServerError::HandshakeTimeout)??;
    let (sender, receiver) = accept_websocket(Box::new(TokioIo::new(upgraded)));
    shared
        .sessions
        .serve(sender, receiver, profile, address, shutdown, None)
        .await;
    Ok(())
}

async fn serve_http2(
    stream: SslStream<TcpStream>,
    server_name: Option<&str>,
    address: IpAddr,
    dispatch: &Arc<Dispatch>,
    mut stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let shared = &dispatch.shared;
    let shutdown = stopping.clone();
    let establish = async {
        let mut connection = http2::server::Builder::new()
            .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
            .max_header_list_size(MAX_HEADER_LIST_SIZE)
            .initial_window_size(HTTP2_WINDOW)
            .initial_connection_window_size(HTTP2_WINDOW)
            .handshake::<_, Bytes>(stream)
            .await?;
        let mut signaling = JoinSet::new();
        loop {
            let next = tokio::select! {
                next = connection.accept() => next,
                Some(_) = signaling.join_next() => continue,
            };
            let Some(next) = next else {
                return Ok::<_, ServerError>(None);
            };
            let (request, respond) = next?;
            if dispatch.shared.camouflage.signals(&request) {
                signaling.spawn(signal_http2(
                    Arc::clone(dispatch),
                    address,
                    request.into_body(),
                    respond,
                ));
                continue;
            }
            if let Some(tunnel) = answer(shared, server_name, request, respond) {
                return Ok(Some((connection, tunnel, signaling)));
            }
        }
    };
    let established = tokio::select! {
        established = timeout(CONNECTION_TIMEOUT, establish) => {
            established.map_err(|_| ServerError::HandshakeTimeout)??
        }
        _ = stopping.changed() => return Ok(()),
    };
    let Some((mut connection, tunnel, mut signaling)) = established else {
        return Ok(());
    };

    let (sender, receiver) = accept_stream(Box::new(tunnel.transport));
    let session = shared.sessions.serve(
        sender,
        receiver,
        Some(tunnel.profile),
        address,
        shutdown,
        None,
    );
    tokio::pin!(session);
    loop {
        tokio::select! {
            () = &mut session => break,
            Some(_) = signaling.join_next() => {}
            next = connection.accept() => match next {
                Some(Ok((request, respond))) => publish(shared, &request, respond),
                _ => {
                    session.await;
                    return Ok(());
                }
            },
        }
    }

    connection.graceful_shutdown();
    let closed = async {
        while let Some(Ok((request, respond))) = connection.accept().await {
            publish(shared, &request, respond);
        }
    };
    let _ = timeout(CLOSE_TIMEOUT, closed).await;
    Ok(())
}

fn answer(
    shared: &Shared,
    server_name: Option<&str>,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> Option<Tunnel> {
    match shared.camouflage.post(&request, server_name) {
        Some(Post::Tunnel(profile)) => {
            let send = respond.send_response(Response::new(()), false).ok()?;
            Some(Tunnel {
                transport: Http2Stream::new(send, request.into_body()),
                profile,
            })
        }
        Some(Post::Malformed) => {
            let mut response = Response::new(());
            *response.status_mut() = StatusCode::BAD_REQUEST;
            let _ = respond.send_response(response, true);
            None
        }
        None => {
            publish(shared, &request, respond);
            None
        }
    }
}

fn publish(shared: &Shared, request: &Request<RecvStream>, respond: SendResponse<Bytes>) {
    let response = shared.publisher.respond(request);
    send(respond, response, request.method() == Method::HEAD);
}

fn send(mut respond: SendResponse<Bytes>, response: Response<Bytes>, head: bool) {
    let (mut parts, body) = response.into_parts();
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    let empty = body.is_empty() || head;
    let Ok(mut send) = respond.send_response(Response::from_parts(parts, ()), empty) else {
        return;
    };
    if !empty {
        let _ = send.send_data(body, true);
    }
}

async fn signal_http2(
    dispatch: Arc<Dispatch>,
    address: IpAddr,
    body: RecvStream,
    respond: SendResponse<Bytes>,
) {
    let answer = match read_offer(body).await {
        Some(offer) => dispatch.offer(&offer, address).await,
        None => Err(Rejection::Invalid),
    };
    send(respond, signaling_response(answer), false);
}

async fn read_offer(mut body: RecvStream) -> Option<Vec<u8>> {
    let mut offer = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.ok()?;
        if offer.len() + chunk.len() > MAX_OFFER_SIZE {
            return None;
        }
        body.flow_control().release_capacity(chunk.len()).ok()?;
        offer.extend_from_slice(&chunk);
    }
    Some(offer)
}

fn signaling_response(answer: Result<String, Rejection>) -> Response<Bytes> {
    let (status, body) = match answer {
        Ok(answer) => (StatusCode::CREATED, Bytes::from(answer)),
        Err(Rejection::Invalid) => (StatusCode::BAD_REQUEST, Bytes::new()),
        Err(Rejection::Busy) => (StatusCode::SERVICE_UNAVAILABLE, Bytes::new()),
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    if status == StatusCode::CREATED {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(SDP_CONTENT_TYPE));
    }
    response
}
