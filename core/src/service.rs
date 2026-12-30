use crate::codec::{ReadError, Reader, pairs};
use crate::error::ErrorCode;
use crate::ip::{ConfigError, IpConfig, MAX_GROUPS, MAX_IP_CONFIG_SIZE};
use crate::varint::{self, DecodeError, EncodeError, MAX_VARINT_SIZE};

pub use crate::ip::IpGroup;

pub const MAX_REQUEST_SIZE: usize = 16_384;
pub const MAX_EARLY_DATA_SIZE: usize = 16_384;
pub const MAX_DETAIL_SIZE: usize = 1024;
pub const MAX_UDP_PAYLOAD_SIZE: usize = 65_527;

pub const IP_PARAM_REQUIRE: u64 = 0x00;
pub const IP_PARAM_LEASE: u64 = 0x01;
pub const IP_PARAM_MTU: u64 = 0x02;
pub const IP_PARAM_DELIVERY: u64 = 0x03;
pub const IP_PARAM_GROUP: u64 = 0x04;

pub const MIN_INTERFACE_MTU: u16 = 1_280;
pub const MAX_INTERFACE_MTU: u16 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceId(u64);

impl ServiceId {
    pub const TCP: Self = Self(0x01);
    pub const UDP: Self = Self(0x02);
    pub const IP: Self = Self(0x03);
    pub const CAPABILITIES: Self = Self(0x04);
    pub const EXTENSION: Self = Self(0x05);

    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    pub const fn to_u64(self) -> u64 {
        self.0
    }

    pub const fn is_core(self) -> bool {
        self.0 >= 0x01 && self.0 <= 0x05
    }

    pub const fn is_extension_defined(self) -> bool {
        self.0 >= 0x80
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub service: ServiceId,
    pub body: &'a [u8],
}

impl<'a> Request<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let service = ServiceId::from_u64(reader.read_varint()?);
        if service != ServiceId::TCP && input.len() > MAX_REQUEST_SIZE {
            return Err(ServiceError::RequestTooLarge { size: input.len() });
        }
        Ok(Self {
            service,
            body: reader.rest(),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        varint::encode_into(self.service.to_u64(), out)?;
        out.extend_from_slice(self.body);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseStatus {
    Ok,
    Error,
}

impl ResponseStatus {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::Error),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Error => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    pub status: ResponseStatus,
    pub code: ErrorCode,
    pub detail: &'a str,
    pub payload: &'a [u8],
}

impl<'a> Response<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let status = reader.read_u8()?;
        let status =
            ResponseStatus::from_u8(status).ok_or(ServiceError::InvalidStatus { status })?;
        let code = ErrorCode::from_wire(reader.read_varint()?);
        let detail_len = usize::try_from(reader.read_varint()?).unwrap_or(usize::MAX);
        if detail_len > MAX_DETAIL_SIZE {
            return Err(ServiceError::DetailTooLong { len: detail_len });
        }
        let detail = reader.read_exact(detail_len)?;
        let detail = core::str::from_utf8(detail).map_err(|_| ServiceError::InvalidDetailUtf8)?;
        if status == ResponseStatus::Ok && code != ErrorCode::NONE {
            return Err(ServiceError::NonzeroCodeOnOk {
                code: code.to_wire(),
            });
        }
        if status == ResponseStatus::Error && code == ErrorCode::NONE {
            return Err(ServiceError::ZeroCodeOnError);
        }
        Ok(Self {
            status,
            code,
            detail,
            payload: reader.rest(),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.detail.len() > MAX_DETAIL_SIZE
            || (self.status == ResponseStatus::Ok && self.code != ErrorCode::NONE)
            || (self.status == ResponseStatus::Error && self.code == ErrorCode::NONE)
        {
            return Err(EncodeError::ValueTooLarge);
        }
        out.push(self.status.to_u8());
        varint::encode_into(self.code.to_wire(), out)?;
        put_bytes(out, self.detail.as_bytes())?;
        out.extend_from_slice(self.payload);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    Dns(&'a str),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
}

impl<'a> Host<'a> {
    pub const HOST_TYPE_DNS: u8 = 0;
    pub const HOST_TYPE_IPV4: u8 = 1;
    pub const HOST_TYPE_IPV6: u8 = 2;

    fn parse(reader: &mut Reader<'a>) -> Result<Self, ServiceError> {
        let ty = reader.read_u8()?;
        let bytes = reader.read_bytes()?;
        match ty {
            Self::HOST_TYPE_DNS => {
                let name =
                    core::str::from_utf8(bytes).map_err(|_| ServiceError::InvalidHostName)?;
                if !valid_dns_name(name) {
                    return Err(ServiceError::InvalidHostName);
                }
                Ok(Self::Dns(name))
            }
            Self::HOST_TYPE_IPV4 => {
                let address = bytes
                    .try_into()
                    .map_err(|_| ServiceError::InvalidHostLength {
                        ty,
                        len: bytes.len(),
                    })?;
                Ok(Self::Ipv4(address))
            }
            Self::HOST_TYPE_IPV6 => {
                let address = bytes
                    .try_into()
                    .map_err(|_| ServiceError::InvalidHostLength {
                        ty,
                        len: bytes.len(),
                    })?;
                Ok(Self::Ipv6(address))
            }
            _ => Err(ServiceError::InvalidHostType { ty }),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Dns(name) => {
                out.push(Self::HOST_TYPE_DNS);
                put_bytes(out, name.as_bytes())?;
            }
            Self::Ipv4(address) => {
                out.push(Self::HOST_TYPE_IPV4);
                put_bytes(out, address)?;
            }
            Self::Ipv6(address) => {
                out.push(Self::HOST_TYPE_IPV6);
                put_bytes(out, address)?;
            }
        }
        Ok(())
    }
}

pub fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name.ends_with('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRequest<'a> {
    pub host: Host<'a>,
    pub port: u16,
}

impl<'a> TcpRequest<'a> {
    pub fn parse_prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), ServiceError> {
        let mut reader = Reader::new(input);
        let host = Host::parse(&mut reader)?;
        let port = read_u16(&mut reader)?;
        if port == 0 {
            return Err(ServiceError::InvalidPort);
        }
        let early_data = reader.rest();
        if early_data.len() > MAX_EARLY_DATA_SIZE {
            return Err(ServiceError::EarlyDataTooLarge {
                size: early_data.len(),
            });
        }
        Ok((Self { host, port }, early_data))
    }

    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let (request, rest) = Self::parse_prefix(input)?;
        if !rest.is_empty() {
            return Err(ServiceError::TrailingBytes);
        }
        Ok(request)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.port == 0 {
            return Err(EncodeError::ValueTooLarge);
        }
        self.host.encode(out)?;
        out.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    Auto,
    Reliable,
    DatagramOnly,
}

impl DeliveryMode {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Auto),
            1 => Some(Self::Reliable),
            2 => Some(Self::DatagramOnly),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Reliable => 1,
            Self::DatagramOnly => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpRequest<'a> {
    pub host: Host<'a>,
    pub port: u16,
    pub delivery: DeliveryMode,
}

impl<'a> UdpRequest<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let host = Host::parse(&mut reader)?;
        let port = read_u16(&mut reader)?;
        if port == 0 {
            return Err(ServiceError::InvalidPort);
        }
        let delivery = reader.read_u8()?;
        let delivery = DeliveryMode::from_u8(delivery)
            .ok_or(ServiceError::InvalidDelivery { value: delivery })?;
        expect_end(&reader)?;
        Ok(Self {
            host,
            port,
            delivery,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.port == 0 {
            return Err(EncodeError::ValueTooLarge);
        }
        self.host.encode(out)?;
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(self.delivery.to_u8());
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpResponse {
    pub flow_id: u64,
}

impl UdpResponse {
    pub fn parse(input: &[u8]) -> Result<Self, ServiceError> {
        let (response, rest) = Self::parse_prefix(input)?;
        expect_end(&Reader::new(rest))?;
        Ok(response)
    }

    pub fn parse_prefix(input: &[u8]) -> Result<(Self, &[u8]), ServiceError> {
        let mut reader = Reader::new(input);
        let flow_id = reader.read_varint()?;
        Ok((Self { flow_id }, reader.rest()))
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        varint::encode_into(self.flow_id, out)
    }
}

pub fn encode_udp_capsule(payload: &[u8], out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if payload.len() > MAX_UDP_PAYLOAD_SIZE {
        return Err(EncodeError::ValueTooLarge);
    }
    put_bytes(out, payload)
}

#[derive(Debug, Clone, Default)]
pub struct UdpCapsuleReader {
    header: [u8; MAX_VARINT_SIZE],
    header_len: usize,
    remaining: Option<usize>,
    payload: Vec<u8>,
    failed: bool,
}

impl UdpCapsuleReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn finish(&self) -> Result<(), ServiceError> {
        if self.failed {
            return Err(ServiceError::CapsuleFailed);
        }
        if self.header_len != 0 || self.remaining.is_some() {
            return Err(ServiceError::Truncated);
        }
        Ok(())
    }

    pub fn next_payload(&mut self, input: &mut &[u8]) -> Result<Option<&[u8]>, ServiceError> {
        if self.failed {
            return Err(ServiceError::CapsuleFailed);
        }
        let remaining = match self.remaining {
            Some(remaining) => remaining,
            None => {
                self.payload.clear();
                let Some(length) = self.read_length(input)? else {
                    return Ok(None);
                };
                length
            }
        };
        let take = remaining.min(input.len());
        let (chunk, rest) = input.split_at(take);
        *input = rest;
        self.payload.extend_from_slice(chunk);
        if take < remaining {
            self.remaining = Some(remaining - take);
            return Ok(None);
        }
        self.remaining = None;
        Ok(Some(&self.payload))
    }

    fn read_length(&mut self, input: &mut &[u8]) -> Result<Option<usize>, ServiceError> {
        while let Some((&byte, rest)) = input.split_first() {
            self.header[self.header_len] = byte;
            self.header_len += 1;
            *input = rest;
            match varint::decode(&self.header[..self.header_len]) {
                Ok((length, _)) => {
                    self.header_len = 0;
                    if length > MAX_UDP_PAYLOAD_SIZE as u64 {
                        self.failed = true;
                        return Err(ServiceError::UdpPayloadTooLarge { size: length });
                    }
                    return Ok(Some(length as usize));
                }
                Err(DecodeError::Truncated) => {}
                Err(_) => {
                    self.failed = true;
                    return Err(ServiceError::NonCanonicalVarint);
                }
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

impl IpFamily {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Ipv4),
            2 => Some(Self::Ipv6),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
        }
    }

    pub const fn address_len(self) -> usize {
        match self {
            Self::Ipv4 => 4,
            Self::Ipv6 => 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupFilter {
    Any,
    Include,
    Exclude,
}

impl GroupFilter {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Any),
            1 => Some(Self::Include),
            2 => Some(Self::Exclude),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::Include => 1,
            Self::Exclude => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpRequest<'a> {
    pub lease: Option<&'a str>,
    pub mtu: Option<u16>,
    pub delivery: Option<DeliveryMode>,
    pub groups: Vec<IpGroup<'a>>,
}

impl<'a> IpRequest<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        if input.len() > MAX_REQUEST_SIZE {
            return Err(ServiceError::RequestTooLarge { size: input.len() });
        }
        let mut reader = Reader::new(input);
        let params = reader.read_bytes()?;
        expect_end(&reader)?;
        let mut request = Self::default();
        let mut seen = 0u8;
        let mut required: Option<&[u8]> = None;
        for pair in pairs(params) {
            let pair = pair.map_err(ServiceError::MalformedTlv)?;
            let (ty, value) = pair.into_parts();
            match ty {
                IP_PARAM_REQUIRE => {
                    if required.is_some() {
                        return Err(ServiceError::DuplicateIpParam { ty });
                    }
                    required = Some(value);
                    seen |= 1 << IP_PARAM_REQUIRE;
                }
                IP_PARAM_LEASE => {
                    if request.lease.is_some() {
                        return Err(ServiceError::DuplicateIpParam { ty });
                    }
                    request.lease = Some(
                        core::str::from_utf8(value).map_err(|_| ServiceError::InvalidLeaseUtf8)?,
                    );
                    seen |= 1 << IP_PARAM_LEASE;
                }
                IP_PARAM_MTU => {
                    if request.mtu.is_some() {
                        return Err(ServiceError::DuplicateIpParam { ty });
                    }
                    let mtu = read_u16_value(ty, value)?;
                    if mtu != 0 && !(MIN_INTERFACE_MTU..=MAX_INTERFACE_MTU).contains(&mtu) {
                        return Err(ServiceError::InvalidMtu { mtu });
                    }
                    request.mtu = Some(mtu);
                    seen |= 1 << IP_PARAM_MTU;
                }
                IP_PARAM_DELIVERY => {
                    if request.delivery.is_some() {
                        return Err(ServiceError::DuplicateIpParam { ty });
                    }
                    let value = read_u8_value(ty, value)?;
                    request.delivery = Some(
                        DeliveryMode::from_u8(value)
                            .ok_or(ServiceError::InvalidDelivery { value })?,
                    );
                    seen |= 1 << IP_PARAM_DELIVERY;
                }
                IP_PARAM_GROUP => {
                    if request.groups.len() == MAX_GROUPS {
                        return Err(ServiceError::TooManyIpGroups);
                    }
                    request
                        .groups
                        .push(IpGroup::parse(value).map_err(|error| match error {
                            ServiceError::Truncated => {
                                ServiceError::MalformedTlv(ReadError::Truncated)
                            }
                            ServiceError::NonCanonicalVarint => {
                                ServiceError::MalformedTlv(ReadError::NonCanonicalVarint)
                            }
                            error => error,
                        })?);
                    seen |= 1 << IP_PARAM_GROUP;
                }
                _ => {}
            }
        }
        if let Some(value) = required {
            let mut req_reader = Reader::new(value);
            while !req_reader.is_empty() {
                let ty = req_reader
                    .read_varint()
                    .map_err(ServiceError::MalformedTlv)?;
                if ty > IP_PARAM_GROUP || seen & (1 << ty) == 0 {
                    return Err(ServiceError::MissingRequiredIpParam { ty });
                }
            }
        }
        Ok(request)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.groups.len() > MAX_GROUPS {
            return Err(EncodeError::ValueTooLarge);
        }
        let mut params = Vec::new();
        if let Some(lease) = self.lease {
            put_tlv(&mut params, IP_PARAM_LEASE, lease.as_bytes())?;
        }
        if let Some(mtu) = self.mtu {
            put_tlv(&mut params, IP_PARAM_MTU, &mtu.to_be_bytes())?;
        }
        if let Some(delivery) = self.delivery {
            put_tlv(&mut params, IP_PARAM_DELIVERY, &[delivery.to_u8()])?;
        }
        for group in &self.groups {
            let mut value = Vec::new();
            group.encode(&mut value)?;
            put_tlv(&mut params, IP_PARAM_GROUP, &value)?;
        }
        put_bytes(out, &params)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpResponse<'a> {
    pub flow_id: u64,
    pub config: &'a [u8],
}

impl<'a> IpResponse<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let (response, rest) = Self::parse_prefix(input)?;
        expect_end(&Reader::new(rest))?;
        Ok(response)
    }

    pub fn parse_prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), ServiceError> {
        let mut reader = Reader::new(input);
        let flow_id = reader.read_varint()?;
        let config_len = reader.read_varint_limited(MAX_IP_CONFIG_SIZE as u64)?;
        let config = reader.read_exact(config_len as usize)?;
        Ok((Self { flow_id, config }, reader.rest()))
    }

    pub fn parse_config(&self) -> Result<IpConfig<'a>, ConfigError> {
        IpConfig::parse(self.config)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.config.len() > MAX_IP_CONFIG_SIZE {
            return Err(EncodeError::ValueTooLarge);
        }
        varint::encode_into(self.flow_id, out)?;
        varint::encode_into(self.config.len() as u64, out)?;
        out.extend_from_slice(self.config);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitiesRequest;

impl CapabilitiesRequest {
    pub fn parse(input: &[u8]) -> Result<Self, ServiceError> {
        if input.is_empty() {
            Ok(Self)
        } else {
            Err(ServiceError::TrailingBytes)
        }
    }

    pub fn encode(&self, _out: &mut Vec<u8>) -> Result<(), EncodeError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionRequest<'a> {
    pub name: &'a [u8],
    pub version: u16,
    pub metadata: &'a [u8],
}

impl<'a> ExtensionRequest<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let name = reader.read_bytes()?;
        let version = read_u16(&mut reader)?;
        let metadata = reader.read_bytes()?;
        expect_end(&reader)?;
        if !crate::params::valid_extension_name(name) {
            return Err(ServiceError::InvalidExtensionName);
        }
        Ok(Self {
            name,
            version,
            metadata,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if !crate::params::valid_extension_name(self.name) {
            return Err(EncodeError::ValueTooLarge);
        }
        put_bytes(out, self.name)?;
        out.extend_from_slice(&self.version.to_be_bytes());
        put_bytes(out, self.metadata)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionResponse<'a> {
    pub version: u16,
    pub metadata: &'a [u8],
    pub data: &'a [u8],
}

impl<'a> ExtensionResponse<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let version = read_u16(&mut reader)?;
        let metadata = reader.read_bytes()?;
        Ok(Self {
            version,
            metadata,
            data: reader.rest(),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.version.to_be_bytes());
        put_bytes(out, self.metadata)?;
        out.extend_from_slice(self.data);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRequest<'a> {
    Tcp {
        request: TcpRequest<'a>,
        early_data: &'a [u8],
    },
    Udp(UdpRequest<'a>),
    Ip(IpRequest<'a>),
    Capabilities(CapabilitiesRequest),
    Extension(ExtensionRequest<'a>),
    Other {
        service: ServiceId,
        body: &'a [u8],
    },
}

impl<'a> ServiceRequest<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let request = Request::parse(input)?;
        match request.service.to_u64() {
            0x01 => {
                let (request, early_data) =
                    TcpRequest::parse_prefix(request.body).map_err(|error| match error {
                        ServiceError::Truncated if input.len() > MAX_REQUEST_SIZE => {
                            ServiceError::RequestTooLarge { size: input.len() }
                        }
                        error => error,
                    })?;
                Ok(Self::Tcp {
                    request,
                    early_data,
                })
            }
            0x02 => Ok(Self::Udp(UdpRequest::parse(request.body)?)),
            0x03 => Ok(Self::Ip(IpRequest::parse(request.body)?)),
            0x04 => Ok(Self::Capabilities(CapabilitiesRequest::parse(
                request.body,
            )?)),
            0x05 => Ok(Self::Extension(ExtensionRequest::parse(request.body)?)),
            _ => Ok(Self::Other {
                service: request.service,
                body: request.body,
            }),
        }
    }

    pub const fn service(&self) -> ServiceId {
        match self {
            Self::Tcp { .. } => ServiceId::TCP,
            Self::Udp(_) => ServiceId::UDP,
            Self::Ip(_) => ServiceId::IP,
            Self::Capabilities(_) => ServiceId::CAPABILITIES,
            Self::Extension(_) => ServiceId::EXTENSION,
            Self::Other { service, .. } => *service,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        match self {
            Self::Tcp {
                request,
                early_data,
            } => {
                request.encode(&mut body)?;
                body.extend_from_slice(early_data);
            }
            Self::Udp(request) => request.encode(&mut body)?,
            Self::Ip(request) => request.encode(&mut body)?,
            Self::Capabilities(request) => request.encode(&mut body)?,
            Self::Extension(request) => request.encode(&mut body)?,
            Self::Other { body: other, .. } => body.extend_from_slice(other),
        }
        Request {
            service: self.service(),
            body: &body,
        }
        .encode(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    Truncated,
    NonCanonicalVarint,
    ExceedsLimit,
    TrailingBytes,
    RequestTooLarge {
        size: usize,
    },
    EarlyDataTooLarge {
        size: usize,
    },
    InvalidHostType {
        ty: u8,
    },
    InvalidHostLength {
        ty: u8,
        len: usize,
    },
    InvalidHostName,
    InvalidPort,
    InvalidExtensionName,
    InvalidDelivery {
        value: u8,
    },
    InvalidTlvLength {
        ty: u64,
        expected: usize,
        actual: usize,
    },
    InvalidMtu {
        mtu: u16,
    },
    DuplicateIpParam {
        ty: u64,
    },
    MissingRequiredIpParam {
        ty: u64,
    },
    MalformedTlv(ReadError),
    InvalidGroup,
    TooManyIpGroups,
    InvalidLeaseUtf8,
    InvalidStatus {
        status: u8,
    },
    NonzeroCodeOnOk {
        code: u64,
    },
    ZeroCodeOnError,
    DetailTooLong {
        len: usize,
    },
    InvalidDetailUtf8,
    UdpPayloadTooLarge {
        size: u64,
    },
    CapsuleFailed,
}

impl ServiceError {
    pub const fn code(self) -> Option<ErrorCode> {
        match self {
            Self::RequestTooLarge { .. }
            | Self::EarlyDataTooLarge { .. }
            | Self::InvalidHostType { .. }
            | Self::InvalidHostLength { .. }
            | Self::InvalidHostName
            | Self::InvalidPort
            | Self::InvalidExtensionName
            | Self::InvalidDelivery { .. }
            | Self::InvalidTlvLength { .. }
            | Self::InvalidMtu { .. }
            | Self::DuplicateIpParam { .. }
            | Self::MissingRequiredIpParam { .. }
            | Self::MalformedTlv(_)
            | Self::InvalidGroup
            | Self::TooManyIpGroups
            | Self::InvalidLeaseUtf8 => Some(ErrorCode::INVALID_REQUEST),
            Self::InvalidStatus { .. }
            | Self::NonzeroCodeOnOk { .. }
            | Self::ZeroCodeOnError
            | Self::DetailTooLong { .. }
            | Self::InvalidDetailUtf8 => Some(ErrorCode::PROTOCOL),
            Self::UdpPayloadTooLarge { .. } => Some(ErrorCode::DATAGRAM_TOO_LARGE),
            Self::Truncated
            | Self::NonCanonicalVarint
            | Self::ExceedsLimit
            | Self::TrailingBytes
            | Self::CapsuleFailed => None,
        }
    }
}

impl From<ReadError> for ServiceError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Truncated => Self::Truncated,
            ReadError::NonCanonicalVarint => Self::NonCanonicalVarint,
            ReadError::ExceedsLimit => Self::ExceedsLimit,
        }
    }
}

fn read_u16(reader: &mut Reader<'_>) -> Result<u16, ServiceError> {
    let bytes = reader.read_exact(2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u16_value(ty: u64, value: &[u8]) -> Result<u16, ServiceError> {
    let bytes: [u8; 2] = value
        .try_into()
        .map_err(|_| ServiceError::InvalidTlvLength {
            ty,
            expected: 2,
            actual: value.len(),
        })?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u8_value(ty: u64, value: &[u8]) -> Result<u8, ServiceError> {
    if value.len() != 1 {
        return Err(ServiceError::InvalidTlvLength {
            ty,
            expected: 1,
            actual: value.len(),
        });
    }
    Ok(value[0])
}

fn expect_end(reader: &Reader<'_>) -> Result<(), ServiceError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(ServiceError::TrailingBytes)
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EncodeError> {
    varint::encode_into(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_tlv(out: &mut Vec<u8>, ty: u64, value: &[u8]) -> Result<(), EncodeError> {
    varint::encode_into(ty, out)?;
    put_bytes(out, value)
}
