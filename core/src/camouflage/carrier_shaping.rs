use crate::carrier::{DEFAULT_SUBPROTOCOL, SubprotocolPolicy};

use super::{ProfileId, ShapingError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierShape<'a> {
    profile: ProfileId,
    path: Option<&'a str>,
    server_name: &'a str,
    subprotocol: Option<SubprotocolPolicy>,
    headers: &'a [(&'a str, &'a str)],
}

impl<'a> CarrierShape<'a> {
    pub fn new(
        profile: ProfileId,
        path: Option<&'a str>,
        server_name: &'a str,
        subprotocol: Option<&str>,
        headers: &'a [(&'a str, &'a str)],
    ) -> Result<Self, ShapingError> {
        let websocket = matches!(
            profile,
            ProfileId::HTTPS_WS
                | ProfileId::H3_WEBSOCKET
                | ProfileId::MQTT_WS
                | ProfileId::RPC_JSON
        );
        let http = websocket
            || matches!(
                profile,
                ProfileId::H2_STREAM | ProfileId::QUIC_WEBTRANSPORT | ProfileId::VIDEO_DASH
            );
        if profile == ProfileId::NONE
            || !profile.is_standard()
            || http != path.is_some()
            || websocket != subprotocol.is_some()
            || (!http && !headers.is_empty())
            || !valid_server_name(server_name)
            || path.is_some_and(|path| {
                !path.starts_with('/')
                    || path.starts_with("//")
                    || !path
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'#' | b'\\'))
            })
            || headers.iter().any(|(name, value)| {
                name.is_empty()
                    || !name.bytes().all(is_header_byte)
                    || !value
                        .bytes()
                        .all(|byte| byte == b'\t' || byte == b' ' || byte.is_ascii_graphic())
            })
        {
            return Err(ShapingError::CarrierShape);
        }
        let subprotocol = subprotocol
            .map(|token| {
                if token.eq_ignore_ascii_case(DEFAULT_SUBPROTOCOL) {
                    return Err(ShapingError::CarrierShape);
                }
                SubprotocolPolicy::new(token).map_err(|_| ShapingError::CarrierShape)
            })
            .transpose()?;
        Ok(Self {
            profile,
            path,
            server_name,
            subprotocol,
            headers,
        })
    }

    pub const fn profile(&self) -> ProfileId {
        self.profile
    }

    pub const fn path(&self) -> Option<&'a str> {
        self.path
    }

    pub const fn server_name(&self) -> &'a str {
        self.server_name
    }

    pub fn subprotocol(&self) -> Option<&str> {
        self.subprotocol.as_ref().map(SubprotocolPolicy::primary)
    }

    pub const fn headers(&self) -> &'a [(&'a str, &'a str)] {
        self.headers
    }

    pub(super) fn matches_request(&self, path: &str, headers: &[(&str, &str)]) -> bool {
        self.path == Some(path) && {
            let mut actual = headers.iter();
            self.headers
                .iter()
                .all(|expected| actual.any(|entry| entry == expected))
        }
    }
}

fn is_header_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn valid_server_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
