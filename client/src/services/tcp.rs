// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use rin_core::TcpRequest;
use rin_core::service::{MAX_EARLY_DATA_SIZE, ServiceId};
use rin_core::{ErrorCode, Response};

use crate::error::ClientError;
use crate::session::{SessionHandle, StreamSender};

use super::{Destination, ServiceReceiver, accepted, open};

pub async fn connect_tcp(
    session: &SessionHandle,
    destination: &Destination,
    early_data: &[u8],
) -> Result<(StreamSender, ServiceReceiver), ClientError> {
    if early_data.len() > MAX_EARLY_DATA_SIZE {
        return Err(ClientError::PayloadTooLarge);
    }
    let mut request = Vec::new();
    TcpRequest {
        host: destination.host()?,
        port: destination.port,
    }
    .encode(&mut request)
    .map_err(|_| ClientError::InvalidDestination)?;
    request.extend_from_slice(early_data);

    let (sender, mut receiver) = open(session, ServiceId::TCP, request).await?;
    let outcome = receiver
        .read_until(|bytes| {
            let response = Response::parse(bytes)?;
            let used = bytes.len() - response.payload.len();
            Ok((accepted(&response).map(|_| ()), used))
        })
        .await?;
    if let Err(error) = outcome {
        sender.reset(ErrorCode::NONE);
        return Err(error);
    }
    Ok((sender, receiver))
}
