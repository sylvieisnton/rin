// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use rin_core::{
    ErrorCode, MAX_UDP_PAYLOAD_SIZE, Protocol, ResponseStatus, UdpCapsuleReader, UdpResponse,
    encode_udp_capsule,
};
use tokio::net::UdpSocket;

use super::{Context, Destination, Inbound, Input, Outbound, response};

pub(super) async fn serve(
    context: &Context,
    destination: &Destination,
    flow_id: u64,
    inbound: &mut Inbound,
    outbound: &mut Outbound,
) {
    let socket = match open(context, destination).await {
        Ok(socket) => socket,
        Err(code) => return outbound.reject(code),
    };
    let Ok(opened) = opened_response(flow_id) else {
        return outbound.reject(ErrorCode::INTERNAL);
    };
    outbound.send(opened).await;

    let ended = tokio::select! {
        uploaded = upload(inbound, &socket) => uploaded,
        code = download(outbound, &socket) => Err(code),
    };
    match ended {
        Ok(()) => outbound.finish(),
        Err(code) => outbound.abort(code),
    }
}

async fn open(context: &Context, destination: &Destination) -> Result<UdpSocket, ErrorCode> {
    let address = context.resolve(Protocol::Udp, destination).await?;
    let local: SocketAddr = match address {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let unreachable = |_| ErrorCode::DESTINATION_UNREACHABLE;
    let socket = UdpSocket::bind(local).await.map_err(unreachable)?;
    socket.connect(address).await.map_err(unreachable)?;
    Ok(socket)
}

fn opened_response(flow_id: u64) -> Result<Vec<u8>, ErrorCode> {
    let internal = |_| ErrorCode::INTERNAL;
    let mut payload = Vec::new();
    UdpResponse { flow_id }
        .encode(&mut payload)
        .map_err(internal)?;
    response(ResponseStatus::Ok, ErrorCode::NONE, &payload).map_err(internal)
}

async fn upload(inbound: &mut Inbound, socket: &UdpSocket) -> Result<(), ErrorCode> {
    let mut capsules = UdpCapsuleReader::new();
    while let Some(input) = inbound.receive().await {
        match input {
            Input::Data(data) => {
                let mut rest = &data[..];
                while let Some(payload) = capsules
                    .next_payload(&mut rest)
                    .map_err(|error| error.code().unwrap_or(ErrorCode::INVALID_REQUEST))?
                {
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

async fn download(outbound: &mut Outbound, socket: &UdpSocket) -> ErrorCode {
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
        let mut capsule = Vec::new();
        if encode_udp_capsule(&buffer[..length], &mut capsule).is_err() {
            return ErrorCode::INTERNAL;
        }
        if !outbound.send(capsule).await {
            return future::pending().await;
        }
    }
}
