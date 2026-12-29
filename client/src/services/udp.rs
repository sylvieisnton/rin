// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use rin_core::params::FEATURE_UDP_DELIVERY_MODES;
use rin_core::service::ServiceId;
use rin_core::{
    DeliveryMode, ErrorCode, Response, UdpCapsuleReader, UdpRequest, UdpResponse,
    encode_udp_capsule,
};

use crate::error::ClientError;
use crate::session::{SessionHandle, StreamSender};

use super::{Destination, ServiceReceiver, accepted, open, require_service};

pub struct UdpSender {
    flow_id: u64,
    stream: StreamSender,
}

impl UdpSender {
    pub const fn flow_id(&self) -> u64 {
        self.flow_id
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ClientError> {
        let mut capsule = Vec::new();
        encode_udp_capsule(payload, &mut capsule).map_err(|_| ClientError::PayloadTooLarge)?;
        self.stream.send(capsule).await
    }

    pub async fn finish(self) -> Result<(), ClientError> {
        self.stream.finish().await
    }
}

pub struct UdpReceiver {
    capsules: UdpCapsuleReader,
    pending: Vec<u8>,
    consumed: usize,
    stream: ServiceReceiver,
}

impl UdpReceiver {
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        loop {
            let mut input = &self.pending[self.consumed..];
            let payload = self.capsules.next_payload(&mut input)?.map(<[u8]>::to_vec);
            self.consumed = self.pending.len() - input.len();
            if payload.is_some() {
                return Ok(payload);
            }
            let Some(data) = self.stream.receive().await? else {
                self.capsules.finish()?;
                return Ok(None);
            };
            self.pending = data;
            self.consumed = 0;
        }
    }
}

pub async fn connect_udp(
    session: &SessionHandle,
    destination: &Destination,
) -> Result<(UdpSender, UdpReceiver), ClientError> {
    require_udp(session)?;
    let mut request = Vec::new();
    UdpRequest {
        host: destination.host()?,
        port: destination.port,
        delivery: DeliveryMode::Reliable,
    }
    .encode(&mut request)
    .map_err(|_| ClientError::InvalidDestination)?;

    let (sender, mut receiver) = open(session, ServiceId::UDP, request).await?;
    let outcome = receiver
        .read_until(|bytes| {
            let response = Response::parse(bytes)?;
            match accepted(&response) {
                Ok(payload) => {
                    let (udp, rest) = UdpResponse::parse_prefix(payload)?;
                    Ok((Ok(udp.flow_id), bytes.len() - rest.len()))
                }
                Err(error) => Ok((Err(error), bytes.len() - response.payload.len())),
            }
        })
        .await?;
    let flow_id = match outcome {
        Ok(flow_id) => flow_id,
        Err(error) => {
            sender.reset(ErrorCode::NONE);
            return Err(error);
        }
    };
    let receiver = UdpReceiver {
        capsules: UdpCapsuleReader::new(),
        pending: Vec::new(),
        consumed: 0,
        stream: receiver,
    };
    Ok((
        UdpSender {
            flow_id,
            stream: sender,
        },
        receiver,
    ))
}

pub(super) fn require_udp(session: &SessionHandle) -> Result<(), ClientError> {
    require_service(session, ServiceId::UDP)?;
    if session.features() & FEATURE_UDP_DELIVERY_MODES == 0 {
        return Err(ClientError::MissingFeature {
            features: FEATURE_UDP_DELIVERY_MODES,
        });
    }
    Ok(())
}
