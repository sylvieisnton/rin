use crate::codec::{ReadError, Reader, pairs};
use crate::error::ErrorCode;
use crate::varint::{self, EncodeError};

pub const MAX_PARAMS_SIZE: usize = 16_384;

pub const TYPE_REQUIRE: u64 = 0x00;
pub const TYPE_MAX_RECORD_SIZE: u64 = 0x01;
pub const TYPE_INITIAL_MAX_DATA: u64 = 0x02;
pub const TYPE_INITIAL_MAX_STREAM_DATA: u64 = 0x03;
pub const TYPE_INITIAL_MAX_STREAMS_2_WAY: u64 = 0x04;
pub const TYPE_INITIAL_MAX_STREAMS_1_WAY: u64 = 0x05;
pub const TYPE_MAX_DATAGRAM_SIZE: u64 = 0x06;
pub const TYPE_IDLE_TIMEOUT_MS: u64 = 0x07;
pub const TYPE_FEATURE_BITS: u64 = 0x08;
pub const TYPE_SERVER_NAME: u64 = 0x09;
pub const TYPE_SERVICE: u64 = 0x0b;
pub const TYPE_EXTENSION: u64 = 0x0c;
pub const TYPE_AUTH_METHOD: u64 = 0x0d;
pub const TYPE_SERVER_TIME: u64 = 0x0e;
pub const TYPE_PROFILE: u64 = 0x0f;
pub const TYPE_PROFILE_SELECTED: u64 = 0x10;

pub const DEFAULT_MAX_RECORD_SIZE: u32 = 16_384;
pub const DEFAULT_INITIAL_MAX_DATA: u64 = 1_048_576;
pub const DEFAULT_INITIAL_MAX_STREAM_DATA: u64 = 262_144;
pub const DEFAULT_INITIAL_MAX_STREAMS_BIDI: u64 = 100;
pub const DEFAULT_INITIAL_MAX_STREAMS_UNI: u64 = 4;
pub const DEFAULT_MAX_DATAGRAM_SIZE: u32 = 0;
pub const DEFAULT_IDLE_TIMEOUT_MS: u32 = 30_000;
pub const DEFAULT_FEATURE_BITS: u64 = 0;
pub const DEFAULT_PROFILE_SELECTED: u8 = 0;

pub const MIN_MAX_RECORD_SIZE: u32 = 1024;
pub const MAX_MAX_RECORD_SIZE: u32 = 1_048_576;
pub const MIN_IDLE_TIMEOUT_MS: u32 = 5_000;
pub const MAX_IDLE_TIMEOUT_MS: u32 = 600_000;
pub const MAX_STREAMS_LIMIT: u64 = 1 << 20;

pub const FEATURE_IP: u64 = 0x0001;
pub const FEATURE_IP_MULTICAST: u64 = 0x0002;
pub const FEATURE_IP_DATAGRAM: u64 = 0x0004;
pub const FEATURE_UDP_DELIVERY_MODES: u64 = 0x0008;
pub const FEATURE_STREAM_PRIORITY: u64 = 0x0010;
pub const FEATURE_EXTENSION_SERVICES: u64 = 0x0040;
pub const KNOWN_FEATURES: u64 = FEATURE_IP
    | FEATURE_IP_MULTICAST
    | FEATURE_IP_DATAGRAM
    | FEATURE_UDP_DELIVERY_MODES
    | FEATURE_STREAM_PRIORITY
    | FEATURE_EXTENSION_SERVICES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service<'a> {
    pub service: u64,
    pub min_version: u16,
    pub max_version: u16,
    pub metadata: &'a [u8],
}

impl<'a> Service<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self, ParamsError> {
        let mut reader = Reader::new(value);
        let service = reader.read_varint()?;
        let min_version = read_u16(&mut reader)?;
        let max_version = read_u16(&mut reader)?;
        let metadata = reader.read_bytes()?;
        expect_end(TYPE_SERVICE, &reader)?;
        if min_version > max_version {
            return Err(ParamsError::MalformedValue { ty: TYPE_SERVICE });
        }
        Ok(Self {
            service,
            min_version,
            max_version,
            metadata,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.min_version > self.max_version {
            return Err(EncodeError::ValueTooLarge);
        }
        varint::encode_into(self.service, out)?;
        out.extend_from_slice(&self.min_version.to_be_bytes());
        out.extend_from_slice(&self.max_version.to_be_bytes());
        put_bytes(out, self.metadata)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    pub name: &'a [u8],
    pub min_version: u16,
    pub max_version: u16,
    pub metadata: &'a [u8],
}

impl<'a> Extension<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self, ParamsError> {
        let mut reader = Reader::new(value);
        let name = reader.read_bytes()?;
        let min_version = read_u16(&mut reader)?;
        let max_version = read_u16(&mut reader)?;
        let metadata = reader.read_bytes()?;
        expect_end(TYPE_EXTENSION, &reader)?;
        if min_version > max_version || !valid_extension_name(name) {
            return Err(ParamsError::MalformedValue { ty: TYPE_EXTENSION });
        }
        Ok(Self {
            name,
            min_version,
            max_version,
            metadata,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.min_version > self.max_version || !valid_extension_name(self.name) {
            return Err(EncodeError::ValueTooLarge);
        }
        put_bytes(out, self.name)?;
        out.extend_from_slice(&self.min_version.to_be_bytes());
        out.extend_from_slice(&self.max_version.to_be_bytes());
        put_bytes(out, self.metadata)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthMethodParam {
    pub method: u8,
    pub required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub id: u8,
    pub padding: u8,
    pub timing: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Param<'a> {
    Require(Vec<u64>),
    MaxRecordSize(u32),
    InitialMaxData(u64),
    InitMaxStrData(u64),
    InitMaxStr2(u64),
    InitMaxStr1(u64),
    MaxDatagramSize(u32),
    IdleTimeoutMs(u32),
    FeatureBits(u64),
    ServerName(&'a str),
    Service(Service<'a>),
    Extension(Extension<'a>),
    AuthMethod(AuthMethodParam),
    ServerTime(u64),
    Profile(Vec<Profile>),
    ProfileSelected(u8),
    Unknown { ty: u64, value: &'a [u8] },
}

impl<'a> Param<'a> {
    pub const fn ty(&self) -> u64 {
        match self {
            Self::Require(_) => TYPE_REQUIRE,
            Self::MaxRecordSize(_) => TYPE_MAX_RECORD_SIZE,
            Self::InitialMaxData(_) => TYPE_INITIAL_MAX_DATA,
            Self::InitMaxStrData(_) => TYPE_INITIAL_MAX_STREAM_DATA,
            Self::InitMaxStr2(_) => TYPE_INITIAL_MAX_STREAMS_2_WAY,
            Self::InitMaxStr1(_) => TYPE_INITIAL_MAX_STREAMS_1_WAY,
            Self::MaxDatagramSize(_) => TYPE_MAX_DATAGRAM_SIZE,
            Self::IdleTimeoutMs(_) => TYPE_IDLE_TIMEOUT_MS,
            Self::FeatureBits(_) => TYPE_FEATURE_BITS,
            Self::ServerName(_) => TYPE_SERVER_NAME,
            Self::Service(_) => TYPE_SERVICE,
            Self::Extension(_) => TYPE_EXTENSION,
            Self::AuthMethod(_) => TYPE_AUTH_METHOD,
            Self::ServerTime(_) => TYPE_SERVER_TIME,
            Self::Profile(_) => TYPE_PROFILE,
            Self::ProfileSelected(_) => TYPE_PROFILE_SELECTED,
            Self::Unknown { ty, .. } => *ty,
        }
    }

    fn encode_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Require(types) => {
                for ty in types {
                    varint::encode_into(*ty, out)?;
                }
            }
            Self::MaxRecordSize(value)
            | Self::MaxDatagramSize(value)
            | Self::IdleTimeoutMs(value) => {
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::InitialMaxData(value)
            | Self::InitMaxStrData(value)
            | Self::InitMaxStr2(value)
            | Self::InitMaxStr1(value)
            | Self::FeatureBits(value)
            | Self::ServerTime(value) => out.extend_from_slice(&value.to_be_bytes()),
            Self::ServerName(name) => out.extend_from_slice(name.as_bytes()),
            Self::Service(service) => service.encode(out)?,
            Self::Extension(extension) => extension.encode(out)?,
            Self::AuthMethod(method) => {
                out.push(method.method);
                out.push(u8::from(method.required));
            }
            Self::Profile(profiles) => {
                let mut seen = [false; 256];
                if profiles.iter().any(|profile| {
                    profile.padding > 4
                        || profile.timing > 4
                        || std::mem::replace(&mut seen[usize::from(profile.id)], true)
                }) {
                    return Err(EncodeError::ValueTooLarge);
                }
                varint::encode_into(profiles.len() as u64, out)?;
                for profile in profiles {
                    out.push(profile.id);
                    out.push(profile.padding);
                    out.push(profile.timing);
                }
            }
            Self::ProfileSelected(id) => out.push(*id),
            Self::Unknown { value, .. } => out.extend_from_slice(value),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionParams<'a> {
    entries: Vec<Param<'a>>,
}

impl<'a> SessionParams<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse(input: &'a [u8]) -> Result<Self, ParamsError> {
        if input.len() > MAX_PARAMS_SIZE {
            return Err(ParamsError::ParamsTooLarge { size: input.len() });
        }
        let mut entries = Vec::new();
        let mut seen = 0u32;
        for pair in pairs(input) {
            let pair = pair.map_err(ParamsError::from)?;
            let ty = pair.ty();
            if is_unique(ty) {
                let bit = 1u32 << ty;
                if seen & bit != 0 {
                    return Err(ParamsError::Duplicate { ty });
                }
                seen |= bit;
            }
            entries.push(parse_param(ty, pair.value())?);
        }
        for required in entries
            .iter()
            .filter_map(|param| match param {
                Param::Require(types) => Some(types),
                _ => None,
            })
            .flatten()
        {
            if !is_known(*required) || !entries.iter().any(|param| param.ty() == *required) {
                return Err(ParamsError::MissingRequired { ty: *required });
            }
        }
        Ok(Self { entries })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        for param in &self.entries {
            let mut value = Vec::new();
            param.encode_value(&mut value)?;
            varint::encode_into(param.ty(), out)?;
            varint::encode_into(value.len() as u64, out)?;
            out.extend_from_slice(&value);
        }
        Ok(())
    }

    pub fn entries(&self) -> &[Param<'a>] {
        &self.entries
    }

    pub fn push(&mut self, param: Param<'a>) {
        self.entries.push(param);
    }

    pub fn get(&self, ty: u64) -> Option<&Param<'a>> {
        self.entries.iter().find(|param| param.ty() == ty)
    }

    pub fn max_record_size(&self) -> u32 {
        self.get_u32(TYPE_MAX_RECORD_SIZE)
            .unwrap_or(DEFAULT_MAX_RECORD_SIZE)
    }

    pub fn initial_max_data(&self) -> u64 {
        self.get_u64(TYPE_INITIAL_MAX_DATA)
            .unwrap_or(DEFAULT_INITIAL_MAX_DATA)
    }

    pub fn initial_max_stream_data(&self) -> u64 {
        self.get_u64(TYPE_INITIAL_MAX_STREAM_DATA)
            .unwrap_or(DEFAULT_INITIAL_MAX_STREAM_DATA)
    }

    pub fn initial_max_streams_bidi(&self) -> u64 {
        self.get_u64(TYPE_INITIAL_MAX_STREAMS_2_WAY)
            .unwrap_or(DEFAULT_INITIAL_MAX_STREAMS_BIDI)
    }

    pub fn initial_max_streams_uni(&self) -> u64 {
        self.get_u64(TYPE_INITIAL_MAX_STREAMS_1_WAY)
            .unwrap_or(DEFAULT_INITIAL_MAX_STREAMS_UNI)
    }

    pub fn max_datagram_size(&self) -> u32 {
        self.get_u32(TYPE_MAX_DATAGRAM_SIZE)
            .unwrap_or(DEFAULT_MAX_DATAGRAM_SIZE)
    }

    pub fn idle_timeout_ms(&self) -> u32 {
        self.get_u32(TYPE_IDLE_TIMEOUT_MS)
            .unwrap_or(DEFAULT_IDLE_TIMEOUT_MS)
    }

    pub fn feature_bits(&self) -> u64 {
        self.get_u64(TYPE_FEATURE_BITS)
            .unwrap_or(DEFAULT_FEATURE_BITS)
    }

    pub fn has_feature(&self, feature: u64) -> bool {
        self.feature_bits() & feature == feature
    }

    pub fn negotiated_features(&self, peer: &Self) -> u64 {
        self.feature_bits() & peer.feature_bits()
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn retain_features(&mut self, offered: u64) {
        if let Some(Param::FeatureBits(bits)) = self
            .entries
            .iter_mut()
            .find(|param| matches!(param, Param::FeatureBits(_)))
        {
            *bits &= offered;
        }
    }

    pub fn server_name(&self) -> Option<&'a str> {
        match self.get(TYPE_SERVER_NAME) {
            Some(Param::ServerName(name)) => Some(name),
            _ => None,
        }
    }

    pub fn services(&self) -> impl Iterator<Item = Service<'a>> + '_ {
        self.entries.iter().filter_map(|param| match param {
            Param::Service(service) => Some(*service),
            _ => None,
        })
    }

    pub fn extensions(&self) -> impl Iterator<Item = Extension<'a>> + '_ {
        self.entries.iter().filter_map(|param| match param {
            Param::Extension(extension) => Some(*extension),
            _ => None,
        })
    }

    pub fn auth_methods(&self) -> impl Iterator<Item = AuthMethodParam> + '_ {
        self.entries.iter().filter_map(|param| match param {
            Param::AuthMethod(method) => Some(*method),
            _ => None,
        })
    }

    pub fn server_time(&self) -> Option<u64> {
        self.get_u64(TYPE_SERVER_TIME)
    }

    pub fn profiles(&self) -> Option<&[Profile]> {
        match self.get(TYPE_PROFILE) {
            Some(Param::Profile(profiles)) => Some(profiles),
            _ => None,
        }
    }

    pub fn profile_selected(&self) -> u8 {
        match self.get(TYPE_PROFILE_SELECTED) {
            Some(Param::ProfileSelected(id)) => *id,
            _ => DEFAULT_PROFILE_SELECTED,
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn set_profile_selected(&mut self, id: u8) {
        if let Some(Param::ProfileSelected(selected)) = self
            .entries
            .iter_mut()
            .find(|param| matches!(param, Param::ProfileSelected(_)))
        {
            *selected = id;
        } else {
            self.push(Param::ProfileSelected(id));
        }
    }

    pub fn required_types(&self) -> &[u64] {
        match self.get(TYPE_REQUIRE) {
            Some(Param::Require(types)) => types,
            _ => &[],
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn wrong_direction_client(&self) -> Option<u64> {
        self.entries.iter().find_map(|param| match param.ty() {
            TYPE_SERVER_NAME
            | TYPE_SERVICE
            | TYPE_EXTENSION
            | TYPE_AUTH_METHOD
            | TYPE_SERVER_TIME
            | TYPE_PROFILE_SELECTED => Some(param.ty()),
            _ => None,
        })
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn wrong_direction_server(&self) -> Option<u64> {
        self.entries.iter().find_map(|param| match param.ty() {
            TYPE_PROFILE => Some(param.ty()),
            _ => None,
        })
    }

    fn get_u32(&self, ty: u64) -> Option<u32> {
        match self.get(ty) {
            Some(
                Param::MaxRecordSize(value)
                | Param::MaxDatagramSize(value)
                | Param::IdleTimeoutMs(value),
            ) => Some(*value),
            _ => None,
        }
    }

    fn get_u64(&self, ty: u64) -> Option<u64> {
        match self.get(ty) {
            Some(
                Param::InitialMaxData(value)
                | Param::InitMaxStrData(value)
                | Param::InitMaxStr2(value)
                | Param::InitMaxStr1(value)
                | Param::FeatureBits(value)
                | Param::ServerTime(value),
            ) => Some(*value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamsError {
    Truncated,
    NonCanonicalVarint,
    ExceedsLimit,
    ParamsTooLarge {
        size: usize,
    },
    InvalidLength {
        ty: u64,
        expected: usize,
        actual: usize,
    },
    TrailingBytes {
        ty: u64,
    },
    InvalidUtf8 {
        ty: u64,
    },
    Duplicate {
        ty: u64,
    },
    MissingRequired {
        ty: u64,
    },
    OutOfRange {
        ty: u64,
        value: u64,
    },
    InvalidRequiredAuth {
        value: u8,
    },
    MalformedValue {
        ty: u64,
    },
}

impl ParamsError {
    pub const fn code(self) -> Option<ErrorCode> {
        match self {
            Self::Duplicate { .. } | Self::OutOfRange { .. } => Some(ErrorCode::PROTOCOL),
            _ => None,
        }
    }
}

impl From<ReadError> for ParamsError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Truncated => Self::Truncated,
            ReadError::NonCanonicalVarint => Self::NonCanonicalVarint,
            ReadError::ExceedsLimit => Self::ExceedsLimit,
        }
    }
}

fn is_repeatable(ty: u64) -> bool {
    matches!(ty, TYPE_SERVICE | TYPE_EXTENSION | TYPE_AUTH_METHOD)
}

fn is_unique(ty: u64) -> bool {
    is_known(ty) && !is_repeatable(ty)
}

fn is_known(ty: u64) -> bool {
    ty <= 0x09 || (0x0b..=TYPE_PROFILE_SELECTED).contains(&ty)
}

pub(crate) fn valid_extension_name(name: &[u8]) -> bool {
    let mut segments = name.split(|&byte| byte == b'.').peekable();
    let Some(first) = segments.next() else {
        return false;
    };
    let valid_segment = |segment: &[u8], first: bool| {
        let mut bytes = segment.iter();
        let Some(&head) = bytes.next() else {
            return false;
        };
        if !head.is_ascii_lowercase() {
            return false;
        }
        bytes.all(|&byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (!first && matches!(byte, b'_' | b'-'))
        })
    };
    valid_segment(first, true)
        && segments.peek().is_some()
        && segments.all(|segment| valid_segment(segment, false))
}

fn parse_param<'a>(ty: u64, value: &'a [u8]) -> Result<Param<'a>, ParamsError> {
    match ty {
        TYPE_REQUIRE => {
            let mut reader = Reader::new(value);
            let mut types = Vec::new();
            while !reader.is_empty() {
                types.push(reader.read_varint()?);
            }
            Ok(Param::Require(types))
        }
        TYPE_MAX_RECORD_SIZE => {
            let value = read_u32(ty, value)?;
            check_range(
                ty,
                u64::from(value),
                u64::from(MIN_MAX_RECORD_SIZE),
                u64::from(MAX_MAX_RECORD_SIZE),
            )?;
            Ok(Param::MaxRecordSize(value))
        }
        TYPE_INITIAL_MAX_DATA => Ok(Param::InitialMaxData(read_u64(ty, value)?)),
        TYPE_INITIAL_MAX_STREAM_DATA => Ok(Param::InitMaxStrData(read_u64(ty, value)?)),
        TYPE_INITIAL_MAX_STREAMS_2_WAY => {
            let value = read_u64(ty, value)?;
            check_range(ty, value, 0, MAX_STREAMS_LIMIT)?;
            Ok(Param::InitMaxStr2(value))
        }
        TYPE_INITIAL_MAX_STREAMS_1_WAY => {
            let value = read_u64(ty, value)?;
            check_range(ty, value, 0, MAX_STREAMS_LIMIT)?;
            Ok(Param::InitMaxStr1(value))
        }
        TYPE_MAX_DATAGRAM_SIZE => Ok(Param::MaxDatagramSize(read_u32(ty, value)?)),
        TYPE_IDLE_TIMEOUT_MS => {
            let value = read_u32(ty, value)?;
            check_range(
                ty,
                u64::from(value),
                u64::from(MIN_IDLE_TIMEOUT_MS),
                u64::from(MAX_IDLE_TIMEOUT_MS),
            )?;
            Ok(Param::IdleTimeoutMs(value))
        }
        TYPE_FEATURE_BITS => Ok(Param::FeatureBits(read_u64(ty, value)?)),
        TYPE_SERVER_NAME => Ok(Param::ServerName(read_str(ty, value)?)),
        TYPE_SERVICE => Ok(Param::Service(Service::parse(value)?)),
        TYPE_EXTENSION => Ok(Param::Extension(Extension::parse(value)?)),
        TYPE_AUTH_METHOD => {
            if value.len() != 2 {
                return Err(ParamsError::InvalidLength {
                    ty,
                    expected: 2,
                    actual: value.len(),
                });
            }
            if value[1] > 1 {
                return Err(ParamsError::InvalidRequiredAuth { value: value[1] });
            }
            Ok(Param::AuthMethod(AuthMethodParam {
                method: value[0],
                required: value[1] == 1,
            }))
        }
        TYPE_SERVER_TIME => Ok(Param::ServerTime(read_u64(ty, value)?)),
        TYPE_PROFILE => Ok(Param::Profile(parse_profiles(value)?)),
        TYPE_PROFILE_SELECTED => {
            if value.len() != 1 {
                return Err(ParamsError::InvalidLength {
                    ty,
                    expected: 1,
                    actual: value.len(),
                });
            }
            Ok(Param::ProfileSelected(value[0]))
        }
        _ => Ok(Param::Unknown { ty, value }),
    }
}

fn parse_profiles(value: &[u8]) -> Result<Vec<Profile>, ParamsError> {
    let mut reader = Reader::new(value);
    let count = reader.read_varint()?;
    let count =
        usize::try_from(count).map_err(|_| ParamsError::MalformedValue { ty: TYPE_PROFILE })?;
    let expected = count
        .checked_mul(3)
        .ok_or(ParamsError::MalformedValue { ty: TYPE_PROFILE })?;
    if reader.remaining() != expected {
        return Err(ParamsError::MalformedValue { ty: TYPE_PROFILE });
    }
    if count > 256 {
        return Err(ParamsError::MalformedValue { ty: TYPE_PROFILE });
    }
    let mut profiles = Vec::with_capacity(count);
    let mut seen = [false; 256];
    for _ in 0..count {
        let offered_profile = Profile {
            id: reader.read_u8()?,
            padding: reader.read_u8()?,
            timing: reader.read_u8()?,
        };
        if offered_profile.padding > 4
            || offered_profile.timing > 4
            || std::mem::replace(&mut seen[usize::from(offered_profile.id)], true)
        {
            return Err(ParamsError::MalformedValue { ty: TYPE_PROFILE });
        }
        profiles.push(offered_profile);
    }
    Ok(profiles)
}

fn check_range(ty: u64, value: u64, min: u64, max: u64) -> Result<(), ParamsError> {
    if value < min || value > max {
        Err(ParamsError::OutOfRange { ty, value })
    } else {
        Ok(())
    }
}

fn read_u16(reader: &mut Reader<'_>) -> Result<u16, ParamsError> {
    let bytes = reader.read_exact(2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(ty: u64, value: &[u8]) -> Result<u32, ParamsError> {
    let bytes: [u8; 4] = value.try_into().map_err(|_| ParamsError::InvalidLength {
        ty,
        expected: 4,
        actual: value.len(),
    })?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64(ty: u64, value: &[u8]) -> Result<u64, ParamsError> {
    let bytes: [u8; 8] = value.try_into().map_err(|_| ParamsError::InvalidLength {
        ty,
        expected: 8,
        actual: value.len(),
    })?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_str(ty: u64, value: &[u8]) -> Result<&str, ParamsError> {
    core::str::from_utf8(value).map_err(|_| ParamsError::InvalidUtf8 { ty })
}

fn expect_end(ty: u64, reader: &Reader<'_>) -> Result<(), ParamsError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(ParamsError::TrailingBytes { ty })
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EncodeError> {
    varint::encode_into(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}
