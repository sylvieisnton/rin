// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use btls::rand::rand_bytes;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, Response};
use rin_core::{
    CarrierShape, CoverPhase, CoverStep, DEFAULT_SUBPROTOCOL, DiscoveryProfile, ProfileId,
    ProfilePolicy, ShapingConfig, SubprotocolPolicy,
};

use crate::carrier::websocket::Upgrade;
use crate::config::Config;

pub(crate) struct Accepted {
    pub(crate) response: Response<Full<Bytes>>,
    pub(crate) profile: Option<ProfilePolicy>,
}

pub(crate) struct Camouflage {
    server_name: Option<String>,
    websocket_path: Option<String>,
    allowed_origins: Vec<String>,
    profile: Option<DiscoveryProfile>,
    shaping: ShapingConfig,
}

impl Camouflage {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            server_name: config.server_name.clone(),
            websocket_path: config.websocket_path.clone(),
            allowed_origins: config
                .discovery
                .endpoints
                .get("websocket")
                .and_then(|endpoint| advertised_origin(endpoint))
                .into_iter()
                .chain(config.allowed_origins.iter().cloned())
                .collect(),
            profile: config.discovery.profiles.first().cloned(),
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
                .allowed_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(origin))
        }) {
            return None;
        }
        let path = request.uri().path_and_query()?.as_str();
        if let Some(profile) = self.profile.as_ref().filter(|profile| profile.path == path) {
            return self.profiled(profile, &upgrade, server_name?, alpn);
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

    fn profiled(
        &self,
        profile: &DiscoveryProfile,
        upgrade: &Upgrade<'_>,
        server_name: &str,
        alpn: &str,
    ) -> Option<Accepted> {
        let subprotocol = profile.subprotocol.as_deref()?;
        let policy = SubprotocolPolicy::new(subprotocol).ok()?;
        let selected = policy.select(upgrade.protocols.iter().copied()).ok()?;

        let mut cover = CoverPhase::new(
            CarrierShape::new(
                ProfileId::HTTPS_WS,
                Some(&profile.path),
                self.server_name.as_deref()?,
                Some(subprotocol),
                &[],
            )
            .ok()?,
        );
        cover
            .observe(CoverStep::Tls {
                server_name: &server_name.to_ascii_lowercase(),
                alpn,
            })
            .ok()?;
        cover
            .observe(CoverStep::HttpRequest {
                method: "GET",
                path: &profile.path,
                headers: &[],
            })
            .ok()?;
        cover
            .observe(CoverStep::WebSocketUpgrade {
                subprotocol: selected,
            })
            .ok()?;

        let mut seed = [0; 32];
        rand_bytes(&mut seed).ok()?;
        let policy = ProfilePolicy::new(cover.finish().ok()?, self.shaping.clone(), seed).ok()?;
        Some(Accepted {
            response: upgrade.response(selected)?,
            profile: Some(policy),
        })
    }
}

fn advertised_origin(endpoint: &str) -> Option<String> {
    let authority = endpoint
        .strip_prefix("wss://")?
        .split(['/', '?', '#'])
        .next()?;
    let authority = authority.strip_suffix(":443").unwrap_or(authority);
    Some(format!("https://{authority}"))
}
