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
    VideoInit,
    VideoSegment,
    DnsMessage,
    MqttConnect,
    MqttConnack,
    JsonRequest,
    JsonResponse,
    StunBinding,
    TurnAllocation,
    TurnPermission,
    SmtpGreeting,
    SmtpAuth,
    SmtpMail,
    SmtpRecipient,
    SmtpData,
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
    Exchange(u8),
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
        use CoverState::{Complete, Exchange, Request, Response, Tls};
        use CoverStep::*;
        let profile = self.shape.profile();
        match (self.state, step) {
            (Tls, CoverStep::Tls { server_name, alpn })
                if self.shape.server_name() == server_name && valid_alpn(profile, alpn) =>
            {
                Some(if self.shape.path().is_some() {
                    Request
                } else {
                    Exchange(0)
                })
            }
            (
                Request,
                HttpRequest {
                    method,
                    path,
                    headers,
                },
            ) if valid_method(profile, method) && self.shape.matches_request(path, headers) => {
                Some(Response)
            }
            (Response, WebSocketUpgrade { subprotocol })
                if self.shape.subprotocol() == Some(subprotocol)
                    && profile != ProfileId::RPC_JSON =>
            {
                Some(if profile == ProfileId::MQTT_WS {
                    Exchange(0)
                } else {
                    Complete
                })
            }
            (Response, HttpResponse)
                if matches!(
                    profile,
                    ProfileId::H2_STREAM | ProfileId::QUIC_WEBTRANSPORT | ProfileId::VIDEO_DASH
                ) =>
            {
                Some(if profile == ProfileId::VIDEO_DASH {
                    Exchange(0)
                } else {
                    Complete
                })
            }
            (Response, WebSocketUpgrade { subprotocol })
                if profile == ProfileId::RPC_JSON
                    && self.shape.subprotocol() == Some(subprotocol) =>
            {
                Some(Exchange(0))
            }
            (Exchange(index), step) => {
                let steps: &[CoverStep<'_>] = match profile {
                    ProfileId::VIDEO_DASH => &[VideoInit, VideoSegment],
                    ProfileId::DOQ => &[DnsMessage],
                    ProfileId::MQTT_WS => &[MqttConnect, MqttConnack],
                    ProfileId::RPC_JSON => &[JsonRequest, JsonResponse],
                    ProfileId::STUN_TURN => &[StunBinding, TurnAllocation, TurnPermission],
                    ProfileId::SMTP_SUBMIT => {
                        &[SmtpGreeting, SmtpAuth, SmtpMail, SmtpRecipient, SmtpData]
                    }
                    _ => return None,
                };
                let next = index + 1;
                (steps.get(usize::from(index)) == Some(&step)).then_some(
                    if usize::from(next) == steps.len() {
                        Complete
                    } else {
                        Exchange(next)
                    },
                )
            }
            _ => None,
        }
    }
}

fn valid_method(profile: ProfileId, method: &str) -> bool {
    match profile {
        ProfileId::HTTPS_WS | ProfileId::MQTT_WS | ProfileId::RPC_JSON | ProfileId::VIDEO_DASH => {
            method == "GET"
        }
        ProfileId::H2_STREAM => matches!(method, "CONNECT" | "POST"),
        ProfileId::QUIC_WEBTRANSPORT | ProfileId::H3_WEBSOCKET => method == "CONNECT",
        _ => false,
    }
}

fn valid_alpn(profile: ProfileId, alpn: &str) -> bool {
    match profile {
        ProfileId::HTTPS_WS | ProfileId::MQTT_WS | ProfileId::RPC_JSON => alpn == "http/1.1",
        ProfileId::H2_STREAM => alpn == "h2",
        ProfileId::QUIC_WEBTRANSPORT | ProfileId::H3_WEBSOCKET => alpn == "h3",
        ProfileId::VIDEO_DASH => matches!(alpn, "h2" | "h3"),
        ProfileId::DOQ => matches!(alpn, "doq" | "dot"),
        ProfileId::STUN_TURN => alpn == "stun.turn",
        ProfileId::SMTP_SUBMIT => matches!(alpn, "" | "submissions"),
        _ => false,
    }
}
