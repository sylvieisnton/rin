// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use rin_core::service::ServiceId;
use rin_core::{ErrorCode, IpRequest, IpResponse, Response};

use crate::error::ClientError;
use crate::session::{SessionHandle, StreamSender};

use super::{ServiceReceiver, accepted, open};

pub struct IpStream {
    pub sender: StreamSender,
    pub receiver: ServiceReceiver,
    pub config: Vec<u8>,
    pub flow_id: u64,
}

pub async fn request_ip(
    session: &SessionHandle,
    request: &IpRequest<'_>,
) -> Result<IpStream, ClientError> {
    let mut encoded = Vec::new();
    request
        .encode(&mut encoded)
        .map_err(|_| ClientError::InvalidRequest)?;

    let (sender, mut receiver) = open(session, ServiceId::IP, encoded).await?;
    let outcome = receiver
        .read_until(|bytes| {
            let response = Response::parse(bytes)?;
            match accepted(&response) {
                Ok(payload) => {
                    let (ip, rest) = IpResponse::parse_prefix(payload)?;
                    let granted = (ip.flow_id, ip.config.to_vec());
                    Ok((Ok(granted), bytes.len() - rest.len()))
                }
                Err(error) => Ok((Err(error), bytes.len() - response.payload.len())),
            }
        })
        .await?;
    match outcome {
        Ok((flow_id, config)) => Ok(IpStream {
            sender,
            receiver,
            config,
            flow_id,
        }),
        Err(error) => {
            sender.reset(ErrorCode::NONE);
            Err(error)
        }
    }
}
