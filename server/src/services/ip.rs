// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rin_core::params::FEATURE_IP_MULTICAST;
use rin_core::{DeliveryMode, ErrorCode, IpGroup, IpRequest, IpResponse, ResponseStatus};

use crate::discovery::unix_time;
use crate::gateway::{Flow, Lease};

use super::{Context, Inbound, Outbound, response};

pub(crate) struct IpCall {
    lease: String,
    mtu: Option<u16>,
    groups: Vec<Vec<u8>>,
}

impl IpCall {
    pub(super) fn new(request: &IpRequest<'_>) -> Result<Self, ErrorCode> {
        if request.delivery == Some(DeliveryMode::DatagramOnly) {
            return Err(ErrorCode::UNSUPPORTED);
        }
        let lease = request.lease.ok_or(ErrorCode::INVALID_REQUEST)?.to_owned();
        let mut groups = Vec::with_capacity(request.groups.len());
        for group in &request.groups {
            let mut encoded = Vec::new();
            group
                .encode(&mut encoded)
                .map_err(|_| ErrorCode::INVALID_REQUEST)?;
            groups.push(encoded);
        }
        Ok(Self {
            lease,
            mtu: request.mtu,
            groups,
        })
    }
}

pub(super) async fn serve(
    context: &Context,
    call: &IpCall,
    flow_id: u64,
    inbound: &mut Inbound,
    outbound: &mut Outbound,
) {
    let (flow, opened) = match open(context, call, flow_id).await {
        Ok(opened) => opened,
        Err(code) => return outbound.reject(code),
    };
    if !outbound.send(opened).await {
        return;
    }
    match flow.run(inbound, outbound).await {
        Ok(()) => outbound.finish(),
        Err(code) => outbound.abort(code),
    }
}

async fn open(
    context: &Context,
    call: &IpCall,
    flow_id: u64,
) -> Result<(Flow, Vec<u8>), ErrorCode> {
    if !context.access.allows_lease(&call.lease) {
        return Err(ErrorCode::AUTHORIZATION_DENIED);
    }
    let gateway = context.gateway.as_ref().ok_or(ErrorCode::UNSUPPORTED)?;
    let groups = call
        .groups
        .iter()
        .map(|group| IpGroup::parse(group))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorCode::INVALID_REQUEST)?;
    let now = unix_time().map_err(|_| ErrorCode::INTERNAL)?;
    let expiry = context.access.expiry();
    if expiry.is_some_and(|expiry| now >= expiry) {
        return Err(ErrorCode::AUTHORIZATION_DENIED);
    }
    let (lease, packets) = Lease::open(gateway, &call.lease, call.mtu, expiry, now).await?;
    let multicast = context.offer.features & FEATURE_IP_MULTICAST != 0;
    let flow = Flow::new(lease, packets, multicast, &groups);

    let config = flow.configuration(&groups)?;
    let mut payload = Vec::new();
    IpResponse {
        flow_id,
        config: &config,
    }
    .encode(&mut payload)
    .map_err(|_| ErrorCode::INTERNAL)?;
    let opened =
        response(ResponseStatus::Ok, ErrorCode::NONE, &payload).map_err(|_| ErrorCode::INTERNAL)?;
    Ok((flow, opened))
}
