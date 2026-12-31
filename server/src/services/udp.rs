// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::convert::Infallible;
use std::future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use rin_core::{
    DeliveryMode, ErrorCode, MAX_UDP_PAYLOAD_SIZE, Protocol, ResponseStatus, UdpCapsuleReader,
    UdpResponse, encode_udp_capsule,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::{Context, DatagramSender, Destination, FlowKind, Inbound, Input, Outbound, response};

const MAX_IPV4_UDP_PAYLOAD_SIZE: usize = 65_507;

pub(super) async fn serve(
    context: &Context,
    destination: &Destination,
    delivery: DeliveryMode,
    flow_id: u64,
    inbound: &mut Inbound,
    outbound: &mut Outbound,
) {
    let (socket, max_payload) = match open(context, destination).await {
        Ok(opened) => opened,
        Err(code) => return outbound.reject(code),
    };
    let flow = if context.datagrams && delivery != DeliveryMode::Reliable {
        outbound.register(flow_id, FlowKind::Udp(delivery)).await
    } else {
        None
    };
    if flow.is_none() && delivery == DeliveryMode::DatagramOnly {
        return outbound.reject(ErrorCode::RESOURCE_LIMIT);
    }
    let (datagrams, incoming) = flow.map_or((None, None), |flow| {
        (Some(flow.sender), Some(flow.incoming))
    });
    let Ok(opened) = opened_response(flow_id) else {
        return outbound.reject(ErrorCode::INTERNAL);
    };
    outbound.send(opened).await;

    let ended = tokio::select! {
        uploaded = upload(inbound, &socket, delivery, max_payload) => uploaded,
        never = forward_datagrams(incoming, &socket, max_payload) => match never {},
        code = download(outbound, &socket, delivery, datagrams) => Err(code),
    };
    match ended {
        Ok(()) => outbound.finish(),
        Err(code) => outbound.abort(code),
    }
}

async fn open(
    context: &Context,
    destination: &Destination,
) -> Result<(UdpSocket, usize), ErrorCode> {
    let address = context.resolve(Protocol::Udp, destination).await?;
    let (local, max_payload): (SocketAddr, usize) = match address {
        SocketAddr::V4(_) => ((Ipv4Addr::UNSPECIFIED, 0).into(), MAX_IPV4_UDP_PAYLOAD_SIZE),
        SocketAddr::V6(_) => ((Ipv6Addr::UNSPECIFIED, 0).into(), MAX_UDP_PAYLOAD_SIZE),
    };
    let unreachable = |_| ErrorCode::DESTINATION_UNREACHABLE;
    let socket = UdpSocket::bind(local).await.map_err(unreachable)?;
    socket.connect(address).await.map_err(unreachable)?;
    Ok((socket, max_payload))
}

fn opened_response(flow_id: u64) -> Result<Vec<u8>, ErrorCode> {
    let internal = |_| ErrorCode::INTERNAL;
    let mut payload = Vec::new();
    UdpResponse { flow_id }
        .encode(&mut payload)
        .map_err(internal)?;
    response(ResponseStatus::Ok, ErrorCode::NONE, &payload).map_err(internal)
}

async fn forward_datagrams(
    incoming: Option<mpsc::Receiver<Vec<u8>>>,
    socket: &UdpSocket,
    max_payload: usize,
) -> Infallible {
    if let Some(mut incoming) = incoming {
        while let Some(payload) = incoming.recv().await {
            if payload.len() <= max_payload {
                let _ = socket.send(&payload).await;
            }
        }
    }
    future::pending().await
}

async fn upload(
    inbound: &mut Inbound,
    socket: &UdpSocket,
    delivery: DeliveryMode,
    max_payload: usize,
) -> Result<(), ErrorCode> {
    let mut capsules = UdpCapsuleReader::new();
    while let Some(input) = inbound.receive().await {
        match input {
            Input::Data(data) => {
                let mut rest = match delivery {
                    DeliveryMode::DatagramOnly => &[],
                    _ => &data[..],
                };
                while let Some(payload) = capsules
                    .next_payload(&mut rest)
                    .map_err(|error| error.code().unwrap_or(ErrorCode::INVALID_REQUEST))?
                {
                    if payload.len() > max_payload {
                        return Err(ErrorCode::DATAGRAM_TOO_LARGE);
                    }
                    let _ = socket.send(payload).await;
                }
                inbound.consumed(data.len());
            }
            Input::Finish => {
                return capsules.finish().map_err(|_| ErrorCode::INVALID_REQUEST);
            }
        }
    }
    Ok(())
}

async fn download(
    outbound: &mut Outbound,
    socket: &UdpSocket,
    delivery: DeliveryMode,
    datagrams: Option<DatagramSender>,
) -> ErrorCode {
    let mut buffer = vec![0; MAX_UDP_PAYLOAD_SIZE];
    loop {
        let received = tokio::select! {
            received = socket.recv(&mut buffer) => received,
            () = outbound.stopped() => return future::pending().await,
        };
        let length = match received {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => continue,
            Err(_) => return ErrorCode::DESTINATION_UNREACHABLE,
        };
        if let Some(datagrams) = &datagrams
            && length <= datagrams.payload_limit()
        {
            datagrams.send(buffer[..length].to_vec()).await;
            continue;
        }
        if delivery == DeliveryMode::DatagramOnly {
            continue;
        }
        let mut capsule = Vec::new();
        if encode_udp_capsule(&buffer[..length], &mut capsule).is_err() {
            return ErrorCode::INTERNAL;
        }
        if !outbound.send(capsule).await {
            return future::pending().await;
        }
    }
}
