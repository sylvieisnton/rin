// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

mod capabilities;
mod ip;
mod passthrough;
mod tcp;
mod udp;

use std::net::IpAddr;

use rin_core::service::{ServiceId, valid_dns_name};
use rin_core::{ErrorCode, Host, Response, ResponseStatus, ServiceError};

use crate::error::ClientError;
use crate::session::{SessionHandle, StreamReceiver, StreamSender};

pub use self::capabilities::{Capabilities, query_capabilities};
pub use self::ip::{IpStream, request_ip};
pub use self::passthrough::{MAX_UDP_ASSOCIATIONS, TcpAdapter, UdpAdapter};
pub use self::tcp::connect_tcp;
pub use self::udp::{UdpReceiver, UdpSender, connect_udp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub host: String,
    pub port: u16,
}

impl Destination {
    fn host(&self) -> Result<Host<'_>, ClientError> {
        let host = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => Host::Ipv4(address.octets()),
            Ok(IpAddr::V6(address)) => Host::Ipv6(address.octets()),
            Err(_) if valid_dns_name(&self.host) => Host::Dns(&self.host),
            Err(_) => return Err(ClientError::InvalidDestination),
        };
        if self.port == 0 {
            return Err(ClientError::InvalidDestination);
        }
        Ok(host)
    }
}

pub struct ServiceReceiver {
    buffered: Vec<u8>,
    stream: StreamReceiver,
}

impl ServiceReceiver {
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if !self.buffered.is_empty() {
            return Ok(Some(std::mem::take(&mut self.buffered)));
        }
        self.stream.receive().await
    }

    pub fn stop(self, code: ErrorCode) {
        self.stream.stop(code);
    }

    async fn read_until<T>(
        &mut self,
        parse: impl Fn(&[u8]) -> Result<(T, usize), ServiceError>,
    ) -> Result<T, ClientError> {
        loop {
            match parse(&self.buffered) {
                Ok((value, used)) => {
                    self.buffered.drain(..used);
                    return Ok(value);
                }
                Err(ServiceError::Truncated) => {}
                Err(error) => return Err(error.into()),
            }
            let data = self
                .stream
                .receive()
                .await?
                .ok_or(ServiceError::Truncated)?;
            self.buffered.extend_from_slice(&data);
        }
    }
}

async fn open(
    session: &SessionHandle,
    service: ServiceId,
    request: Vec<u8>,
) -> Result<(StreamSender, ServiceReceiver), ClientError> {
    require_service(session, service)?;
    let (mut sender, stream) = session.open(service).await?;
    if !request.is_empty() {
        sender.send(request).await?;
    }
    let receiver = ServiceReceiver {
        buffered: Vec::new(),
        stream,
    };
    Ok((sender, receiver))
}

fn require_service(session: &SessionHandle, service: ServiceId) -> Result<(), ClientError> {
    let service = service.to_u64();
    if !session.services().contains(&service) {
        return Err(ClientError::MissingService { service });
    }
    Ok(())
}

fn accepted<'a>(response: &Response<'a>) -> Result<&'a [u8], ClientError> {
    match response.status {
        ResponseStatus::Ok => Ok(response.payload),
        _ => Err(ClientError::ServiceRejected {
            code: response.code,
            detail: response.detail.to_owned(),
        }),
    }
}
