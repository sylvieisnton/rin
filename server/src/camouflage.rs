// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use btls::rand::rand_bytes;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ORIGIN};
use hyper::{Method, Request, Response};
use rin_core::{
    CarrierShape, CoverPhase, CoverStep, DEFAULT_SUBPROTOCOL, DiscoveryProfile, ProfileId,
    ProfilePolicy, ShapingConfig, SubprotocolPolicy,
};

use crate::carrier::websocket::Upgrade;
use crate::config::Config;

pub(crate) const SDP_CONTENT_TYPE: &str = "application/sdp";

pub(crate) struct Accepted {
    pub(crate) response: Response<Full<Bytes>>,
    pub(crate) profile: Option<ProfilePolicy>,
}

pub(crate) enum Post {
    Tunnel(ProfilePolicy),
    Malformed,
}

struct Cover<'a> {
    profile: ProfileId,
    path: &'a str,
    server_name: &'a str,
    alpn: &'a str,
    method: &'a str,
    subprotocol: Option<&'a str>,
    response: CoverStep<'a>,
}

pub(crate) struct Camouflage {
    server_name: Option<String>,
    websocket_path: Option<String>,
    websocket_origins: Vec<String>,
    websocket_profile: Option<DiscoveryProfile>,
    http2_path: Option<String>,
    http2_profile: Option<DiscoveryProfile>,
    webtransport_path: Option<String>,
    webtransport_origins: Vec<String>,
    webtransport_profile: Option<DiscoveryProfile>,
    webrtc_path: Option<String>,
    webrtc_origins: Vec<String>,
    shaping: ShapingConfig,
}

impl Camouflage {
    pub(crate) fn new(config: &Config) -> Self {
        let endpoint = |carrier| {
            config
                .discovery
                .endpoints
                .get(carrier)
                .and_then(|endpoint| split_endpoint(endpoint))
        };
        let profile = |id: ProfileId| {
            config
                .discovery
                .profiles
                .iter()
                .find(|profile| profile.id == id.get())
                .cloned()
        };
        Self {
            server_name: config.server_name.clone(),
            websocket_path: config.websocket_path.clone(),
            websocket_origins: endpoint("websocket")
                .map(|(origin, _)| origin)
                .into_iter()
                .chain(config.allowed_origins.iter().cloned())
                .collect(),
            websocket_profile: profile(ProfileId::HTTPS_WS),
            http2_path: endpoint("http2").map(|(_, path)| path),
            http2_profile: profile(ProfileId::H2_STREAM),
            webtransport_path: endpoint("webtransport").map(|(_, path)| path),
            webtransport_origins: endpoint("webtransport")
                .map(|(origin, _)| origin)
                .into_iter()
                .chain(config.allowed_origins.iter().cloned())
                .collect(),
            webtransport_profile: profile(ProfileId::QUIC_WEBTRANSPORT),
            webrtc_path: config
                .webrtc_listen
                .and_then(|_| endpoint("webrtc"))
                .map(|(_, path)| path),
            webrtc_origins: endpoint("webrtc")
                .map(|(origin, _)| origin)
                .into_iter()
                .chain(config.allowed_origins.iter().cloned())
                .collect(),
            shaping: config.shaping.clone(),
        }
    }

    pub(crate) fn upgrade<B>(
        &self,
        request: &Request<B>,
        server_name: Option<&str>,
        alpn: &str,
    ) -> Option<Accepted> {
        let upgrade = Upgrade::parse(request)?;
        if upgrade.origin.is_some_and(|origin| {
            !self
                .websocket_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(origin))
        }) {
            return None;
        }
        let path = request.uri().path_and_query()?.as_str();
        let profiled = self
            .websocket_profile
            .as_ref()
            .filter(|profile| profile.path == path);
        if let Some(profile) = profiled {
            return self.profiled_upgrade(profile, &upgrade, server_name?, alpn);
        }
        if self.websocket_path.as_deref() != Some(path) {
            return None;
        }
        let policy = SubprotocolPolicy::new(DEFAULT_SUBPROTOCOL).ok()?;
        let selected = policy.select(upgrade.protocols.iter().copied()).ok()?;
        Some(Accepted {
            response: upgrade.response(selected)?,
            profile: None,
        })
    }

    pub(crate) fn post<B>(&self, request: &Request<B>, server_name: Option<&str>) -> Option<Post> {
        if request.method() != Method::POST {
            return None;
        }
        let path = request.uri().path_and_query()?.as_str();
        let matches_profile = self
            .http2_profile
            .as_ref()
            .is_some_and(|profile| profile.path == path);
        if !matches_profile && self.http2_path.as_deref() != Some(path) {
            return None;
        }
        let policy = self.policy(Cover {
            profile: ProfileId::H2_STREAM,
            path,
            server_name: server_name?,
            alpn: "h2",
            method: "POST",
            subprotocol: None,
            response: CoverStep::HttpResponse,
        })?;
        let headers = request.headers();
        if headers.contains_key(CONTENT_LENGTH) || headers.contains_key(CONTENT_ENCODING) {
            return Some(Post::Malformed);
        }
        Some(Post::Tunnel(policy))
    }

    pub(crate) fn signals<B>(&self, request: &Request<B>) -> bool {
        if request.method() != Method::POST {
            return false;
        }
        let path = request.uri().path_and_query().map(|path| path.as_str());
        if self.webrtc_path.is_none() || path != self.webrtc_path.as_deref() {
            return false;
        }
        let headers = request.headers();
        let mut content_types = headers.get_all(CONTENT_TYPE).iter();
        let is_offer = content_types
            .next()
            .is_some_and(|value| value.as_bytes() == SDP_CONTENT_TYPE.as_bytes())
            && content_types.next().is_none();
        let mut origins = headers.get_all(ORIGIN).iter();
        let allowed_origin = match (origins.next(), origins.next()) {
            (None, _) => true,
            (Some(origin), None) => self
                .webrtc_origins
                .iter()
                .any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(origin.as_bytes())),
            (Some(_), Some(_)) => false,
        };
        is_offer && allowed_origin
    }

    pub(crate) fn connect(
        &self,
        path: &str,
        origin: Option<&str>,
        server_name: Option<&str>,
    ) -> Option<Option<ProfilePolicy>> {
        if origin.is_some_and(|origin| {
            !self
                .webtransport_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(origin))
        }) {
            return None;
        }
        let profiled = self
            .webtransport_profile
            .as_ref()
            .is_some_and(|profile| profile.path == path);
        if !profiled {
            return (self.webtransport_path.as_deref() == Some(path)).then_some(None);
        }
        self.policy(Cover {
            profile: ProfileId::QUIC_WEBTRANSPORT,
            path,
            server_name: server_name?,
            alpn: "h3",
            method: "CONNECT",
            subprotocol: None,
            response: CoverStep::HttpResponse,
        })
        .map(Some)
    }

    fn profiled_upgrade(
        &self,
        profile: &DiscoveryProfile,
        upgrade: &Upgrade<'_>,
        server_name: &str,
        alpn: &str,
    ) -> Option<Accepted> {
        let subprotocol = profile.subprotocol.as_deref()?;
        let policy = SubprotocolPolicy::new(subprotocol).ok()?;
        let selected = policy.select(upgrade.protocols.iter().copied()).ok()?;
        let profile = self.policy(Cover {
            profile: ProfileId::HTTPS_WS,
            path: &profile.path,
            server_name,
            alpn,
            method: "GET",
            subprotocol: Some(subprotocol),
            response: CoverStep::WebSocketUpgrade {
                subprotocol: selected,
            },
        })?;
        Some(Accepted {
            response: upgrade.response(selected)?,
            profile: Some(profile),
        })
    }

    fn policy(&self, exchange: Cover<'_>) -> Option<ProfilePolicy> {
        let shape = CarrierShape::new(
            exchange.profile,
            Some(exchange.path),
            self.server_name.as_deref()?,
            exchange.subprotocol,
            &[],
        )
        .ok()?;
        let mut cover = CoverPhase::new(shape);
        cover
            .observe(CoverStep::Tls {
                server_name: &exchange.server_name.to_ascii_lowercase(),
                alpn: exchange.alpn,
            })
            .ok()?;
        cover
            .observe(CoverStep::HttpRequest {
                method: exchange.method,
                path: exchange.path,
                headers: &[],
            })
            .ok()?;
        cover.observe(exchange.response).ok()?;

        let shaping = ShapingConfig {
            profile: exchange.profile,
            ..self.shaping.clone()
        };
        let mut seed = [0; 32];
        rand_bytes(&mut seed).ok()?;
        ProfilePolicy::new(cover.finish().ok()?, shaping, seed).ok()
    }
}

fn split_endpoint(endpoint: &str) -> Option<(String, String)> {
    let rest = endpoint
        .strip_prefix("wss://")
        .or_else(|| endpoint.strip_prefix("https://"))?;
    let rest = rest.split('#').next()?;
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let authority = authority.strip_suffix(":443").unwrap_or(authority);
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Some((format!("https://{authority}"), path))
}
