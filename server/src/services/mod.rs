// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

mod capabilities;
mod channel;
mod ip;
mod tcp;
mod udp;

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rin_core::params::{FEATURE_IP_DATAGRAM, FEATURE_UDP_DELIVERY_MODES};
use rin_core::service::{MAX_EARLY_DATA_SIZE, MAX_REQUEST_SIZE};
use rin_core::{
    DeliveryMode, ErrorCode, Host, Protocol, Reader, Response, ResponseStatus, ServiceError,
    ServiceId, ServiceRequest, SocketRules, SocketTarget, VarIntEncodeError,
};
use tokio::sync::Semaphore;
use tokio::task;
use tokio::time::timeout;

use crate::gateway::Gateway;
use crate::policy::{Access, Egress};

use ip::IpCall;

pub(crate) use capabilities::Offer;
pub(crate) use channel::{
    Datagram, DatagramFlow, DatagramSender, Event, Events, FlowKind, Inbound, Input, Outbound,
};

const MAX_LOOKUPS: usize = 64;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Network {
    egress: Egress,
    lookups: Arc<Semaphore>,
}

impl Network {
    pub(crate) fn new(exceptions: SocketRules) -> Self {
        Self {
            egress: Egress::new(exceptions),
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        }
    }

    async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>, ErrorCode> {
        let query = async {
            let permit = Arc::clone(&self.lookups).acquire_owned().await.ok()?;
            let name = name.to_owned();
            let lookup = task::spawn_blocking(move || {
                let _permit = permit;
                let addresses = (name.as_str(), 0).to_socket_addrs()?;
                Ok::<_, std::io::Error>(addresses.map(|address| address.ip()).collect::<Vec<_>>())
            });
            lookup.await.ok()?.ok()
        };
        timeout(RESOLVE_TIMEOUT, query)
            .await
            .map_err(|_| ErrorCode::TIMEOUT)?
            .filter(|addresses| !addresses.is_empty())
            .ok_or(ErrorCode::RESOLUTION_FAILED)
    }
}

pub(crate) struct Context {
    pub(crate) network: Arc<Network>,
    pub(crate) access: Access,
    pub(crate) offer: Offer,
    pub(crate) capabilities: Vec<u8>,
    pub(crate) gateway: Option<Arc<Gateway>>,
    pub(crate) datagrams: bool,
}

impl Context {
    async fn resolve(
        &self,
        protocol: Protocol,
        destination: &Destination,
    ) -> Result<SocketAddr, ErrorCode> {
        let port = destination.port;
        let requested = match &destination.host {
            Name::Dns(name) => SocketTarget::Hostname(name),
            Name::Address(address) => SocketTarget::Address(*address),
        };
        if !self.access.allows(protocol, &requested, port) {
            return Err(ErrorCode::AUTHORIZATION_DENIED);
        }
        let addresses = match &destination.host {
            Name::Dns(name) => self.network.lookup(name).await?,
            Name::Address(address) => vec![*address],
        };
        addresses
            .into_iter()
            .map(|address| address.to_canonical())
            .find(|&address| self.network.egress.permits(protocol, address, port))
            .map(|address| SocketAddr::new(address, port))
            .ok_or(ErrorCode::POLICY_BLOCKED)
    }
}

enum Name {
    Dns(String),
    Address(IpAddr),
}

impl From<Host<'_>> for Name {
    fn from(host: Host<'_>) -> Self {
        match host {
            Host::Dns(name) => Self::Dns(name.to_owned()),
            Host::Ipv4(address) => Self::Address(IpAddr::from(address)),
            Host::Ipv6(address) => Self::Address(IpAddr::from(address).to_canonical()),
        }
    }
}

pub(crate) struct Destination {
    host: Name,
    port: u16,
}

impl Destination {
    fn new(host: Host<'_>, port: u16) -> Result<Self, ErrorCode> {
        if port == 0 {
            return Err(ErrorCode::INVALID_REQUEST);
        }
        Ok(Self {
            host: host.into(),
            port,
        })
    }
}

pub(crate) enum Call {
    Tcp(Destination),
    Udp(Destination, DeliveryMode),
    Ip(IpCall),
    Capabilities,
}

pub(crate) enum Parsed {
    Incomplete,
    Invalid(ErrorCode),
    Complete { call: Call, length: usize },
}

pub(crate) fn parse(context: &Context, input: &[u8], finished: bool) -> Parsed {
    match parse_call(context, input) {
        Ok(Some((call, length))) => Parsed::Complete { call, length },
        Ok(None) if finished || input.len() > MAX_REQUEST_SIZE => {
            Parsed::Invalid(ErrorCode::INVALID_REQUEST)
        }
        Ok(None) => Parsed::Incomplete,
        Err(code) => Parsed::Invalid(code),
    }
}

fn parse_call(context: &Context, input: &[u8]) -> Result<Option<(Call, usize)>, ErrorCode> {
    let Ok(service) = Reader::new(input).read_varint() else {
        return Ok(None);
    };
    let service = ServiceId::from_u64(service);
    if !context.offer.services.contains(&service) {
        return Err(ErrorCode::UNSUPPORTED);
    }
    if service == ServiceId::TCP {
        return match ServiceRequest::parse(input) {
            Ok(ServiceRequest::Tcp {
                request,
                early_data,
            }) => {
                let destination = Destination::new(request.host, request.port)?;
                Ok(Some((
                    Call::Tcp(destination),
                    input.len() - early_data.len(),
                )))
            }
            Ok(_) => Err(ErrorCode::INVALID_REQUEST),
            Err(ServiceError::Truncated) => Ok(None),
            Err(error) => Err(error.code().unwrap_or(ErrorCode::INVALID_REQUEST)),
        };
    }

    for length in 1..=input.len().min(MAX_REQUEST_SIZE) {
        let call = match ServiceRequest::parse(&input[..length]) {
            Err(ServiceError::Truncated) => continue,
            Err(error) => return Err(error.code().unwrap_or(ErrorCode::INVALID_REQUEST)),
            Ok(ServiceRequest::Capabilities(_)) if length == input.len() => Call::Capabilities,
            Ok(ServiceRequest::Ip(_) | ServiceRequest::Udp(_))
                if input.len() - length > MAX_EARLY_DATA_SIZE =>
            {
                return Err(ErrorCode::INVALID_REQUEST);
            }
            Ok(ServiceRequest::Ip(request)) => {
                let datagrams = context.offer.features & FEATURE_IP_DATAGRAM != 0;
                Call::Ip(IpCall::new(&request, datagrams)?)
            }
            Ok(ServiceRequest::Udp(request)) => {
                let negotiated = context.offer.features & FEATURE_UDP_DELIVERY_MODES != 0;
                match request.delivery {
                    DeliveryMode::Auto => {}
                    DeliveryMode::Reliable if negotiated => {}
                    DeliveryMode::DatagramOnly if negotiated && context.datagrams => {}
                    _ => return Err(ErrorCode::UNSUPPORTED),
                }
                let destination = Destination::new(request.host, request.port)?;
                Call::Udp(destination, request.delivery)
            }
            Ok(_) => return Err(ErrorCode::INVALID_REQUEST),
        };
        return Ok(Some((call, length)));
    }
    Ok(None)
}

pub(crate) fn response(
    status: ResponseStatus,
    code: ErrorCode,
    payload: &[u8],
) -> Result<Vec<u8>, VarIntEncodeError> {
    let mut encoded = Vec::new();
    Response {
        status,
        code,
        detail: "",
        payload,
    }
    .encode(&mut encoded)?;
    Ok(encoded)
}

pub(crate) async fn serve(
    context: Arc<Context>,
    call: Call,
    flow_id: u64,
    mut inbound: Inbound,
    mut outbound: Outbound,
) {
    match call {
        Call::Tcp(destination) => {
            tcp::serve(&context, &destination, &mut inbound, &mut outbound).await;
        }
        Call::Udp(destination, delivery) => {
            udp::serve(
                &context,
                &destination,
                delivery,
                flow_id,
                &mut inbound,
                &mut outbound,
            )
            .await;
        }
        Call::Ip(call) => {
            ip::serve(&context, &call, flow_id, &mut inbound, &mut outbound).await;
        }
        Call::Capabilities => {}
    }
    outbound.done();
}
