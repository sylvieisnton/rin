// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use rin_core::params::MAX_PARAMS_SIZE;
use rin_core::service::ServiceId;
use rin_core::{ErrorCode, Response, SessionParams};

use crate::error::ClientError;
use crate::session::SessionHandle;

use super::{accepted, open};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    encoded: Vec<u8>,
}

impl Capabilities {
    pub fn params(&self) -> Result<SessionParams<'_>, ClientError> {
        Ok(SessionParams::parse(&self.encoded)?)
    }
}

pub async fn query_capabilities(session: &SessionHandle) -> Result<Capabilities, ClientError> {
    let (sender, mut receiver) = open(session, ServiceId::CAPABILITIES, Vec::new()).await?;
    sender.finish().await?;
    let outcome = receiver
        .read_until(|bytes| {
            let response = Response::parse(bytes)?;
            let used = bytes.len() - response.payload.len();
            Ok((accepted(&response).map(|_| ()), used))
        })
        .await?;
    if let Err(error) = outcome {
        receiver.stop(ErrorCode::NONE);
        return Err(error);
    }

    let mut encoded = Vec::new();
    while let Some(data) = receiver.receive().await? {
        if encoded.len() + data.len() > MAX_PARAMS_SIZE {
            receiver.stop(ErrorCode::SIZE);
            return Err(ClientError::CapabilitiesTooLarge);
        }
        encoded.extend_from_slice(&data);
    }
    let capabilities = Capabilities { encoded };
    capabilities.params()?;
    Ok(capabilities)
}
