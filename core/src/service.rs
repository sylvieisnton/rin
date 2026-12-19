use crate::codec::{ReadError, Reader, pairs};
use crate::error::ErrorCode;
use crate::varint::{self, EncodeError};

pub const MAX_REQUEST_SIZE: usize = 16_384;
pub const MAX_EARLY_DATA_SIZE: usize = 16_384;
pub const MAX_DETAIL_SIZE: usize = 1_024;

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
        if input.len() > MAX_REQUEST_SIZE {
            return Err(ServiceError::RequestTooLarge { size: input.len() });
        }
        let mut reader = Reader::new(input);
        let service = ServiceId::from_u64(reader.read_varint()?);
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
        let detail = reader.read_bytes()?;
        if detail.len() > MAX_DETAIL_SIZE {
            return Err(ServiceError::DetailTooLong { len: detail.len() });
        }
        let detail = core::str::from_utf8(detail).map_err(|_| ServiceError::InvalidDetailUtf8)?;
        if status == ResponseStatus::Ok && code != ErrorCode::NONE {
            return Err(ServiceError::NonzeroCodeOnOk {
                code: code.to_wire(),
            });
        }
        Ok(Self {
            status,
            code,
            detail,
            payload: reader.rest(),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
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
    if !name.is_ascii() || name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return false;
    }
    name.split('.').all(|label| !label.is_empty())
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
        let mut reader = Reader::new(input);
        let flow_id = reader.read_varint()?;
        expect_end(&reader)?;
        Ok(Self { flow_id })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        varint::encode_into(self.flow_id, out)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpGroup<'a> {
    pub family: IpFamily,
    pub group: &'a [u8],
    pub filter: GroupFilter,
    pub sources: Vec<&'a [u8]>,
}

impl<'a> IpGroup<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(value);
        let family = reader.read_u8()?;
        let family = IpFamily::from_u8(family).ok_or(ServiceError::InvalidGroup)?;
        let address_len = family.address_len();
        let group = reader
            .read_exact(address_len)
            .map_err(|_| ServiceError::InvalidGroup)?;
        let filter = reader.read_u8()?;
        let filter = GroupFilter::from_u8(filter).ok_or(ServiceError::InvalidGroup)?;
        let count = reader.read_varint()?;
        let count = usize::try_from(count).map_err(|_| ServiceError::InvalidGroup)?;
        if count > reader.remaining() / address_len {
            return Err(ServiceError::InvalidGroup);
        }
        let mut sources = Vec::with_capacity(count);
        for _ in 0..count {
            sources.push(
                reader
                    .read_exact(address_len)
                    .map_err(|_| ServiceError::InvalidGroup)?,
            );
        }
        expect_end(&reader).map_err(|_| ServiceError::InvalidGroup)?;
        Ok(Self {
            family,
            group,
            filter,
            sources,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let address_len = self.family.address_len();
        debug_assert_eq!(self.group.len(), address_len);
        out.push(self.family.to_u8());
        out.extend_from_slice(self.group);
        out.push(self.filter.to_u8());
        varint::encode_into(self.sources.len() as u64, out)?;
        for source in &self.sources {
            debug_assert_eq!(source.len(), address_len);
            out.extend_from_slice(source);
        }
        Ok(())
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
        let mut request = Self::default();
        for pair in pairs(input) {
            let pair = pair.map_err(ServiceError::MalformedTlv)?;
            let (ty, value) = pair.into_parts();
            match ty {
                IP_PARAM_LEASE => {
                    if request.lease.is_some() {
                        return Err(ServiceError::DuplicateIpParam { ty });
                    }
                    request.lease = Some(
                        core::str::from_utf8(value).map_err(|_| ServiceError::InvalidLeaseUtf8)?,
                    );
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
                }
                IP_PARAM_GROUP => request.groups.push(IpGroup::parse(value)?),
                _ => {}
            }
        }
        Ok(request)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if let Some(lease) = self.lease {
            put_tlv(out, IP_PARAM_LEASE, lease.as_bytes())?;
        }
        if let Some(mtu) = self.mtu {
            put_tlv(out, IP_PARAM_MTU, &mtu.to_be_bytes())?;
        }
        if let Some(delivery) = self.delivery {
            put_tlv(out, IP_PARAM_DELIVERY, &[delivery.to_u8()])?;
        }
        for group in &self.groups {
            let mut value = Vec::new();
            group.encode(&mut value)?;
            put_tlv(out, IP_PARAM_GROUP, &value)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpResponse<'a> {
    pub flow_id: u64,
    pub config: &'a [u8],
}

impl<'a> IpResponse<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, ServiceError> {
        let mut reader = Reader::new(input);
        let flow_id = reader.read_varint()?;
        Ok(Self {
            flow_id,
            config: reader.rest(),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        varint::encode_into(self.flow_id, out)?;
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
        Ok(Self {
            name,
            version,
            metadata,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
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
                let (request, early_data) = TcpRequest::parse_prefix(request.body)?;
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
    MalformedTlv(ReadError),
    InvalidGroup,
    InvalidLeaseUtf8,
    InvalidStatus {
        status: u8,
    },
    NonzeroCodeOnOk {
        code: u64,
    },
    DetailTooLong {
        len: usize,
    },
    InvalidDetailUtf8,
}

impl ServiceError {
    pub const fn code(self) -> Option<ErrorCode> {
        match self {
            Self::RequestTooLarge { .. }
            | Self::EarlyDataTooLarge { .. }
            | Self::InvalidHostType { .. }
            | Self::InvalidHostLength { .. }
            | Self::InvalidHostName
            | Self::InvalidDelivery { .. }
            | Self::InvalidTlvLength { .. }
            | Self::InvalidMtu { .. }
            | Self::DuplicateIpParam { .. }
            | Self::MalformedTlv(_)
            | Self::InvalidGroup
            | Self::InvalidLeaseUtf8 => Some(ErrorCode::INVALID_REQUEST),
            Self::InvalidStatus { .. }
            | Self::NonzeroCodeOnOk { .. }
            | Self::DetailTooLong { .. }
            | Self::InvalidDetailUtf8 => Some(ErrorCode::PROTOCOL),
            Self::Truncated
            | Self::NonCanonicalVarint
            | Self::ExceedsLimit
            | Self::TrailingBytes => None,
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
