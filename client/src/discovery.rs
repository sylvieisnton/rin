// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brotli_decompressor::Decompressor;
use flate2::read::{GzDecoder, ZlibDecoder};
use http_body_util::{BodyExt, Empty, Limited};
use http2::RecvStream;
use http2::frame::{PseudoId, PseudoOrder, StreamDependency, StreamId};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_ENCODING, CONTENT_TYPE, LOCATION};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rin_core::{
    DISCOVERY_MEDIA_TYPE, Discovery, DiscoveryCache, MAX_DISCOVERY_SIZE, ProfileId,
    SIGNATURE_HEADER, SubprotocolPolicy,
};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_btls::SslStream;

use crate::browser;
use crate::config::{AuthConfig, CarrierKind, Config, Endpoint, Trust};
use crate::error::ClientError;
use crate::tls::{Alpn, TlsClient};

pub const DISCOVERY_PATH: &str = "/.well-known/rin";
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_REDIRECTS: usize = 5;
const MAX_CACHE_SIZE: usize = MAX_DISCOVERY_SIZE * 2;
const DECOMPRESSION_BUFFER_SIZE: usize = 4096;

#[derive(Debug, Clone)]
pub struct ServerTrust {
    pub identity_key: [u8; 32],
    pub token_key: Option<[u8; 32]>,
    pub endpoint: Endpoint,
    pub subprotocol: Option<String>,
    pub document: Option<Discovery>,
}

enum Body {
    Http1(Incoming),
    Http2(RecvStream),
}

struct SignedDocument {
    body: Vec<u8>,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCache {
    origin: String,
    signature: String,
    body: String,
}

pub async fn resolve_trust(config: &Config, tls: &TlsClient) -> Result<ServerTrust, ClientError> {
    let (pinned_identity, pinned_token_key) = match &config.trust {
        Trust::Pinned {
            identity_key,
            token_key,
            ..
        } => (Some(*identity_key), *token_key),
        Trust::Origin { .. } => (None, None),
    };
    let has_token_key = pinned_token_key.is_some() || config.auth == AuthConfig::Anonymous;
    if let (Some(identity_key), Some(endpoint)) = (pinned_identity, &config.endpoint)
        && has_token_key
    {
        return Ok(ServerTrust {
            identity_key,
            token_key: pinned_token_key,
            endpoint: endpoint.clone(),
            subprotocol: config.subprotocol.clone(),
            document: None,
        });
    }

    let origin = config
        .trust
        .discovery()
        .ok_or(ClientError::MissingEndpoint)?;
    let document = obtain_document(config, tls, origin, pinned_identity.as_ref()).await?;
    let (endpoint, subprotocol) = select_endpoint(config, origin, &document)?;
    Ok(ServerTrust {
        identity_key: document.identity_key,
        token_key: pinned_token_key.or(Some(document.token_key)),
        endpoint,
        subprotocol,
        document: Some(document),
    })
}

async fn obtain_document(
    config: &Config,
    tls: &TlsClient,
    origin: &Endpoint,
    pinned_identity: Option<&[u8; 32]>,
) -> Result<Discovery, ClientError> {
    let origin_url = origin.origin();
    let mut cache = DiscoveryCache::new();
    if let Some(path) = &config.discovery_cache {
        load_cache(path, &origin_url, pinned_identity, &mut cache)?;
    }

    let fetched = tokio::time::timeout(DISCOVERY_TIMEOUT, fetch(tls, origin))
        .await
        .unwrap_or(Err(ClientError::DiscoveryTimeout));
    match fetched {
        Ok(signed) => {
            let document = cache
                .verify_and_store(
                    &origin_url,
                    &signed.body,
                    &signed.signature,
                    pinned_identity,
                )?
                .clone();
            if let Some(path) = &config.discovery_cache {
                save_cache(path, &origin_url, &signed)?;
            }
            Ok(document)
        }
        Err(
            error @ (ClientError::Connect { .. }
            | ClientError::Tls(_)
            | ClientError::Http(_)
            | ClientError::Http2(_)
            | ClientError::DiscoveryTimeout),
        ) => cache
            .get(&origin_url)
            .map(|cached| cached.document().clone())
            .ok_or(error),
        Err(error) => Err(error),
    }
}

async fn fetch(tls: &TlsClient, origin: &Endpoint) -> Result<SignedDocument, ClientError> {
    let origin_url = origin.origin();
    let mut path = DISCOVERY_PATH.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let response = get(tls, origin, &path).await?;
        let status = response.status();
        match status {
            StatusCode::OK => return read_document(response).await,
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                path = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|location| location.to_str().ok())
                    .and_then(|location| same_origin_path(&origin_url, location))
                    .ok_or(ClientError::DiscoveryRedirect)?;
            }
            _ => {
                return Err(ClientError::DiscoveryStatus {
                    status: status.as_u16(),
                });
            }
        }
    }
    Err(ClientError::DiscoveryRedirect)
}

async fn get(
    tls: &TlsClient,
    origin: &Endpoint,
    path: &str,
) -> Result<Response<Body>, ClientError> {
    let stream = tls.connect(origin.host(), origin.port(), Alpn::Web).await?;
    if stream.ssl().selected_alpn_protocol() == Some(b"h2") {
        get_http2(stream, &origin.origin(), path).await
    } else {
        get_http1(stream, &origin.origin(), path).await
    }
}

async fn get_http2(
    stream: SslStream<TcpStream>,
    origin_url: &str,
    path: &str,
) -> Result<Response<Body>, ClientError> {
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

    let request = request_headers(origin_url)
        .into_iter()
        .fold(
            Request::get(format!("{origin_url}{path}")),
            |request, (name, value)| request.header(name, value),
        )
        .header("priority", browser::FETCH_PRIORITY)
        .body(())
        .map_err(|_| ClientError::DiscoveryRedirect)?;
    let (response, _) = sender.ready().await?.send_request(request, true)?;
    Ok(response.await?.map(Body::Http2))
}

async fn get_http1(
    stream: SslStream<TcpStream>,
    origin_url: &str,
    path: &str,
) -> Result<Response<Body>, ClientError> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(connection);

    let authority = origin_url.trim_start_matches("https://");
    let request = request_headers(origin_url)
        .into_iter()
        .fold(
            Request::get(path)
                .header("host", authority)
                .header("connection", "keep-alive"),
            |request, (name, value)| request.header(name, value),
        )
        .body(Empty::<Bytes>::new())
        .map_err(|_| ClientError::DiscoveryRedirect)?;
    Ok(sender.send_request(request).await?.map(Body::Http1))
}

fn request_headers(origin_url: &str) -> [(&'static str, String); 11] {
    [
        ("sec-ch-ua-platform", browser::SEC_CH_UA_PLATFORM.to_owned()),
        ("user-agent", browser::USER_AGENT.to_owned()),
        ("sec-ch-ua", browser::SEC_CH_UA.to_owned()),
        ("sec-ch-ua-mobile", browser::SEC_CH_UA_MOBILE.to_owned()),
        ("accept", "*/*".to_owned()),
        ("sec-fetch-site", "same-origin".to_owned()),
        ("sec-fetch-mode", "cors".to_owned()),
        ("sec-fetch-dest", "empty".to_owned()),
        ("referer", format!("{origin_url}/")),
        ("accept-encoding", browser::ACCEPT_ENCODING.to_owned()),
        ("accept-language", browser::ACCEPT_LANGUAGE.to_owned()),
    ]
}

async fn read_document(response: Response<Body>) -> Result<SignedDocument, ClientError> {
    let headers = response.headers();
    let media_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).trim());
    if !media_type.is_some_and(|value| value.eq_ignore_ascii_case(DISCOVERY_MEDIA_TYPE)) {
        return Err(ClientError::DiscoveryMediaType);
    }

    let mut signatures = headers.get_all(SIGNATURE_HEADER).iter();
    let signature = match (signatures.next(), signatures.next()) {
        (Some(signature), None) => signature.to_str().ok(),
        _ => None,
    }
    .ok_or(ClientError::DiscoverySignatureMissing)?
    .to_owned();

    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    let encoding = match (encodings.next(), encodings.next()) {
        (None, _) => None,
        (Some(encoding), None) => Some(
            encoding
                .to_str()
                .map_err(|_| ClientError::DiscoveryBody)?
                .to_owned(),
        ),
        _ => return Err(ClientError::DiscoveryBody),
    };

    let body = read_body(response.into_body()).await?;
    let body = match encoding {
        Some(encoding) => decode_body(&encoding, &body)?,
        None => body,
    };
    Ok(SignedDocument { body, signature })
}

async fn read_body(body: Body) -> Result<Vec<u8>, ClientError> {
    match body {
        Body::Http1(body) => Ok(Limited::new(body, MAX_DISCOVERY_SIZE)
            .collect()
            .await
            .map_err(|_| ClientError::DiscoveryBody)?
            .to_bytes()
            .to_vec()),
        Body::Http2(mut body) => {
            let mut contents = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|_| ClientError::DiscoveryBody)?;
                if chunk.len() > MAX_DISCOVERY_SIZE - contents.len() {
                    return Err(ClientError::DiscoveryBody);
                }
                contents.extend_from_slice(&chunk);
                body.flow_control()
                    .release_capacity(chunk.len())
                    .map_err(|_| ClientError::DiscoveryBody)?;
            }
            Ok(contents)
        }
    }
}

fn decode_body(encoding: &str, body: &[u8]) -> Result<Vec<u8>, ClientError> {
    let decoder: Box<dyn Read + '_> = match encoding {
        "identity" => Box::new(body),
        "gzip" => Box::new(GzDecoder::new(body)),
        "deflate" => Box::new(ZlibDecoder::new(body)),
        "br" => Box::new(Decompressor::new(body, DECOMPRESSION_BUFFER_SIZE)),
        "zstd" => Box::new(StreamingDecoder::new(body).map_err(|_| ClientError::DiscoveryBody)?),
        _ => return Err(ClientError::DiscoveryBody),
    };
    let mut decoded = Vec::new();
    decoder
        .take(MAX_DISCOVERY_SIZE as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| ClientError::DiscoveryBody)?;
    if decoded.len() > MAX_DISCOVERY_SIZE {
        return Err(ClientError::DiscoveryBody);
    }
    Ok(decoded)
}

fn same_origin_path(origin_url: &str, location: &str) -> Option<String> {
    let path = location.strip_prefix(origin_url).unwrap_or(location);
    (path.starts_with('/') && !path.starts_with("//") && !path.contains('#'))
        .then(|| path.to_owned())
}

fn select_endpoint(
    config: &Config,
    origin: &Endpoint,
    document: &Discovery,
) -> Result<(Endpoint, Option<String>), ClientError> {
    let profile = config.profile_id();
    let listed = if profile == ProfileId::NONE {
        None
    } else {
        let listed = document
            .profiles
            .iter()
            .find(|listed| listed.id == profile.get())
            .ok_or(ClientError::ProfileNotListed)?;
        Some(listed)
    };

    let subprotocol = match &config.subprotocol {
        Some(subprotocol) => Some(subprotocol.clone()),
        None => listed
            .and_then(|listed| listed.subprotocol.clone())
            .filter(|_| config.carrier == CarrierKind::WebSocket),
    };
    if let Some(subprotocol) = &subprotocol {
        SubprotocolPolicy::new(subprotocol)?;
    }

    let endpoint = match (&config.endpoint, listed) {
        (Some(endpoint), _) => endpoint.clone(),
        (None, Some(listed)) => {
            let origin_url = origin.origin();
            let authority = origin_url.trim_start_matches("https://");
            let scheme = if config.carrier == CarrierKind::WebSocket {
                "wss"
            } else {
                "https"
            };
            Endpoint::parse(&format!("{scheme}://{authority}{}", listed.path))?
        }
        (None, None) => {
            let url = document.endpoints.get(config.carrier.as_str()).ok_or(
                ClientError::NoDiscoveredEndpoint {
                    carrier: config.carrier,
                },
            )?;
            Endpoint::parse(url)?
        }
    };
    config.check_endpoint(&endpoint)?;
    Ok((endpoint, subprotocol))
}

fn load_cache(
    path: &Path,
    origin_url: &str,
    pinned_identity: Option<&[u8; 32]>,
    cache: &mut DiscoveryCache,
) -> Result<(), ClientError> {
    let io_error = |error| ClientError::Io {
        path: path.to_owned(),
        error,
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error(error)),
    };
    let mut contents = Vec::new();
    file.take(MAX_CACHE_SIZE as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(io_error)?;
    let malformed = || ClientError::MalformedCache {
        path: path.to_owned(),
    };
    if contents.len() > MAX_CACHE_SIZE {
        return Err(malformed());
    }
    let raw: RawCache = serde_json::from_slice(&contents).map_err(|_| malformed())?;
    if raw.origin != origin_url {
        return Ok(());
    }
    let body = URL_SAFE_NO_PAD.decode(raw.body).map_err(|_| malformed())?;
    cache.verify_and_store(origin_url, &body, &raw.signature, pinned_identity)?;
    Ok(())
}

fn save_cache(path: &Path, origin_url: &str, signed: &SignedDocument) -> Result<(), ClientError> {
    let io_error = |error| ClientError::Io {
        path: path.to_owned(),
        error,
    };
    let contents = serde_json::to_vec(&RawCache {
        origin: origin_url.to_owned(),
        signature: signed.signature.clone(),
        body: URL_SAFE_NO_PAD.encode(&signed.body),
    })
    .map_err(|_| ClientError::MalformedCache {
        path: path.to_owned(),
    })?;

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(io_error(error)),
        _ => {}
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| file.write_all(&contents))
        .and_then(|()| fs::rename(&temporary, path))
        .map_err(io_error)
}
