use super::{CarrierShape, ProfileId, ShapingError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverStep<'a> {
    Tls {
        server_name: &'a str,
        alpn: &'a str,
    },
    HttpRequest {
        method: &'a str,
        path: &'a str,
        headers: &'a [(&'a str, &'a str)],
    },
    WebSocketUpgrade {
        subprotocol: &'a str,
    },
    HttpResponse,
}

#[derive(Debug)]
pub struct CoverPhase<'a> {
    shape: CarrierShape<'a>,
    state: CoverState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoverState {
    Tls,
    Request,
    Response,
    Complete,
    Failed,
}

#[derive(Debug)]
pub struct CompletedCover(ProfileId);

impl CompletedCover {
    pub const fn profile(&self) -> ProfileId {
        self.0
    }
}

impl<'a> CoverPhase<'a> {
    pub fn new(shape: CarrierShape<'a>) -> Self {
        Self {
            shape,
            state: CoverState::Tls,
        }
    }

    pub fn observe(&mut self, step: CoverStep<'_>) -> Result<(), ShapingError> {
        self.state = self.transition(step).unwrap_or(CoverState::Failed);
        if self.state == CoverState::Failed {
            return Err(ShapingError::CoverMismatch);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<CompletedCover, ShapingError> {
        if self.state != CoverState::Complete {
            return Err(ShapingError::CoverIncomplete);
        }
        Ok(CompletedCover(self.shape.profile()))
    }

    fn transition(&self, step: CoverStep<'_>) -> Option<CoverState> {
        use CoverState::{Complete, Request, Response, Tls};
        let profile = self.shape.profile();
        match (self.state, step) {
            (Tls, CoverStep::Tls { server_name, alpn })
                if self.shape.server_name() == server_name && valid_alpn(profile, alpn) =>
            {
                Some(Request)
            }
            (
                Request,
                CoverStep::HttpRequest {
                    method,
                    path,
                    headers,
                },
            ) if valid_method(profile, method) && self.shape.matches_request(path, headers) => {
                Some(Response)
            }
            (Response, CoverStep::WebSocketUpgrade { subprotocol })
                if self.shape.subprotocol() == Some(subprotocol) =>
            {
                Some(Complete)
            }
            (Response, CoverStep::HttpResponse)
                if matches!(profile, ProfileId::H2_STREAM | ProfileId::QUIC_WEBTRANSPORT) =>
            {
                Some(Complete)
            }
            _ => None,
        }
    }
}

fn valid_method(profile: ProfileId, method: &str) -> bool {
    match profile {
        ProfileId::HTTPS_WS => method == "GET",
        ProfileId::H2_STREAM => matches!(method, "CONNECT" | "POST"),
        ProfileId::QUIC_WEBTRANSPORT => method == "CONNECT",
        _ => false,
    }
}

fn valid_alpn(profile: ProfileId, alpn: &str) -> bool {
    match profile {
        ProfileId::HTTPS_WS => alpn == "http/1.1",
        ProfileId::H2_STREAM => alpn == "h2",
        ProfileId::QUIC_WEBTRANSPORT => alpn == "h3",
        _ => false,
    }
}
