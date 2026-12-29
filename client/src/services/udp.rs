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
use crate::session::{DatagramReceiver, DatagramSender, FlowKind, SessionHandle, StreamSender};

use super::{Destination, ServiceReceiver, accepted, open, require_service};

pub struct UdpSender {
    flow_id: u64,
    stream: StreamSender,
    datagrams: Option<DatagramSender>,
}

impl UdpSender {
    pub const fn flow_id(&self) -> u64 {
        self.flow_id
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ClientError> {
        if let Some(datagrams) = &self.datagrams
            && payload.len() <= datagrams.payload_limit()
        {
            datagrams.send(payload.to_vec());
            return Ok(());
        }
        let mut capsule = Vec::new();
        encode_udp_capsule(payload, &mut capsule).map_err(|_| ClientError::PayloadTooLarge)?;
        self.stream.send(capsule).await
    }

    pub async fn finish(self) -> Result<(), ClientError> {
        self.stream.finish().await
    }
}

pub struct UdpReceiver {
    capsules: CapsuleSource,
    datagrams: Option<DatagramReceiver>,
}

impl UdpReceiver {
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        let Some(datagrams) = &mut self.datagrams else {
            return self.capsules.receive().await;
        };
        tokio::select! {
            Some(payload) = datagrams.receive() => Ok(Some(payload)),
            received = self.capsules.receive() => received,
        }
    }
}

struct CapsuleSource {
    capsules: UdpCapsuleReader,
    pending: Vec<u8>,
    consumed: usize,
    stream: ServiceReceiver,
}

impl CapsuleSource {
    async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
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
        delivery: if session.has_datagrams() {
            DeliveryMode::Auto
        } else {
            DeliveryMode::Reliable
        },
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
    let (datagram_sender, datagram_receiver) = if session.has_datagrams() {
        session
            .register_datagrams(sender.stream_id(), flow_id, FlowKind::Udp)
            .await
            .ok()
            .unzip()
    } else {
        (None, None)
    };
    let receiver = UdpReceiver {
        capsules: CapsuleSource {
            capsules: UdpCapsuleReader::new(),
            pending: Vec::new(),
            consumed: 0,
            stream: receiver,
        },
        datagrams: datagram_receiver,
    };
    Ok((
        UdpSender {
            flow_id,
            stream: sender,
            datagrams: datagram_sender,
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
