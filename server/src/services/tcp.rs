// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::time::Duration;

use rin_core::{ErrorCode, Protocol, ResponseStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use super::{Context, Destination, Inbound, Input, Outbound, response};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CHUNK_SIZE: usize = 32_768;

pub(super) async fn serve(
    context: &Context,
    destination: &Destination,
    inbound: &mut Inbound,
    outbound: &mut Outbound,
) {
    let stream = match connect(context, destination).await {
        Ok(stream) => stream,
        Err(code) => return outbound.reject(code),
    };
    let Ok(opened) = response(ResponseStatus::Ok, ErrorCode::NONE, &[]) else {
        return outbound.reject(ErrorCode::INTERNAL);
    };
    outbound.send(opened).await;

    let (mut reader, mut writer) = stream.into_split();
    let copied = tokio::try_join!(
        upload(inbound, &mut writer),
        download(outbound, &mut reader)
    );
    if copied.is_err() {
        outbound.abort(ErrorCode::DESTINATION_UNREACHABLE);
    }
}

async fn connect(context: &Context, destination: &Destination) -> Result<TcpStream, ErrorCode> {
    let address = context.resolve(Protocol::Tcp, destination).await?;
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| ErrorCode::TIMEOUT)?
        .map_err(|error| match error.kind() {
            io::ErrorKind::ConnectionRefused => ErrorCode::CONNECTION_REFUSED,
            io::ErrorKind::TimedOut => ErrorCode::TIMEOUT,
            _ => ErrorCode::DESTINATION_UNREACHABLE,
        })?;
    stream
        .set_nodelay(true)
        .map_err(|_| ErrorCode::DESTINATION_UNREACHABLE)?;
    Ok(stream)
}

async fn upload(inbound: &mut Inbound, writer: &mut OwnedWriteHalf) -> io::Result<()> {
    while let Some(input) = inbound.receive().await {
        match input {
            Input::Data(data) => {
                writer.write_all(&data).await?;
                inbound.consumed(data.len());
            }
            Input::Finish => return writer.shutdown().await,
        }
    }
    Ok(())
}

async fn download(outbound: &mut Outbound, reader: &mut OwnedReadHalf) -> io::Result<()> {
    let mut buffer = vec![0; CHUNK_SIZE];
    loop {
        let length = tokio::select! {
            read = reader.read(&mut buffer) => read?,
            () = outbound.stopped() => return Ok(()),
        };
        if length == 0 {
            outbound.finish();
            return Ok(());
        }
        if !outbound.send(buffer[..length].to_vec()).await {
            return Ok(());
        }
    }
}
