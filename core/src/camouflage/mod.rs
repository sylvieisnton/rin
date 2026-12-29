mod carrier_shaping;
mod cover;
mod padding;
mod profile;
mod shaping_model;
mod timing;

use std::time::Duration;

pub use carrier_shaping::CarrierShape;
pub use cover::{CompletedCover, CoverPhase, CoverStep};
pub use padding::{DEFAULT_BUCKETS, PaddingMode, RecordSizer, SizeBucket, pad_to};
pub use profile::ProfilePolicy;
pub use shaping_model::{DEFAULT_SHAPE_MODEL, ShapeModel};
pub use timing::{CoverTraffic, TimingMode, TimingModel};

use crate::params::Profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(u8);

impl ProfileId {
    pub const NONE: Self = Self(0);
    pub const HTTPS_WS: Self = Self(1);
    pub const H2_STREAM: Self = Self(2);
    pub const QUIC_WEBTRANSPORT: Self = Self(3);
    pub const H3_WEBSOCKET: Self = Self(4);
    pub const VIDEO_DASH: Self = Self(5);
    pub const DOQ: Self = Self(6);
    pub const MQTT_WS: Self = Self(7);
    pub const RPC_JSON: Self = Self(8);
    pub const STUN_TURN: Self = Self(9);
    pub const SMTP_SUBMIT: Self = Self(10);

    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }

    pub const fn is_standard(self) -> bool {
        self.0 <= 10
    }

    pub const fn is_reserved(self) -> bool {
        self.0 >= 16 && self.0 <= 31
    }

    pub const fn is_private(self) -> bool {
        self.0 >= 32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileInfo {
    pub id: ProfileId,
    pub name: &'static str,
    pub carrier: &'static str,
}

pub const fn profile_info(id: ProfileId) -> Option<ProfileInfo> {
    let (name, carrier) = match id.0 {
        0 => ("none", "any"),
        1 => ("https-ws", "WebSocket over TLS"),
        2 => ("h2-stream", "TLS/TCP or WebTransport"),
        3 => ("quic-webtransport", "WebTransport"),
        4 => ("h3-websocket", "WebSocket over HTTP/3"),
        5 => ("video-dash", "WebSocket or WebTransport"),
        6 => ("doq", "TLS/TCP or QUIC stream"),
        7 => ("mqtt-ws", "WebSocket over TLS"),
        8 => ("rpc-json", "WebSocket over TLS"),
        9 => ("stun-turn", "UDP/TCP/TLS"),
        10 => ("smtp-submit", "TLS/TCP"),
        _ => return None,
    };
    Some(ProfileInfo { id, name, carrier })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedProfile {
    pub profile: ProfileId,
    pub padding: PaddingMode,
    pub timing: TimingMode,
}

pub fn select_profile(
    offered: &[Profile],
    selected: u8,
    required: Option<ProfileId>,
) -> Result<SelectedProfile, ShapingError> {
    let profile = ProfileId::new(selected);
    if let Some(required) = required
        && profile != required
    {
        return Err(ShapingError::ProfileRequired {
            required: required.get(),
            selected,
        });
    }
    if !(offered.is_empty() && selected == 0) && !offered.iter().any(|entry| entry.id == selected) {
        return Err(ShapingError::ProfileNotOffered { id: selected });
    }
    let selected_offer = offered
        .iter()
        .find(|entry| entry.id == selected)
        .copied()
        .unwrap_or(Profile {
            id: 0,
            padding: PaddingMode::None.to_u8(),
            timing: TimingMode::None.to_u8(),
        });
    let selected_padding =
        PaddingMode::from_u8(selected_offer.padding).ok_or(ShapingError::InvalidPaddingHint {
            value: selected_offer.padding,
        })?;
    let selected_timing =
        TimingMode::from_u8(selected_offer.timing).ok_or(ShapingError::InvalidTimingHint {
            value: selected_offer.timing,
        })?;
    Ok(SelectedProfile {
        profile,
        padding: selected_padding,
        timing: selected_timing,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapingConfig {
    pub profile: ProfileId,
    pub padding: PaddingMode,
    pub timing: TimingMode,
    pub max_record_size: u32,
    pub quantum: u16,
    pub max_delay_ms: u16,
    pub buckets: Vec<SizeBucket>,
    pub shape_model: ShapeModel,
    pub cover_interval_ms: u32,
    pub max_cover_rate: u32,
    pub cover_budget: u64,
}

impl Default for ShapingConfig {
    fn default() -> Self {
        Self {
            profile: ProfileId::NONE,
            padding: PaddingMode::None,
            timing: TimingMode::None,
            max_record_size: 16_384,
            quantum: 1024,
            max_delay_ms: 0,
            buckets: DEFAULT_BUCKETS.to_vec(),
            shape_model: DEFAULT_SHAPE_MODEL,
            cover_interval_ms: 0,
            max_cover_rate: 0,
            cover_budget: 0,
        }
    }
}

impl ShapingConfig {
    pub fn validate(&self) -> Result<(), ShapingError> {
        padding::validate_max_record_size(self.max_record_size)?;
        if !(64..=4096).contains(&self.quantum) || u32::from(self.quantum) > self.max_record_size {
            return Err(ShapingError::InvalidQuantum { size: self.quantum });
        }
        if (matches!(self.padding, PaddingMode::Shape) || matches!(self.timing, TimingMode::Shape))
            && self.shape_model != DEFAULT_SHAPE_MODEL
        {
            return Err(ShapingError::UnsupportedShapeModel {
                name: self.shape_model.name,
                version: self.shape_model.version,
            });
        }
        if self.max_delay_ms > 250 {
            return Err(ShapingError::InvalidMaxDelay {
                ms: self.max_delay_ms,
            });
        }
        if self.padding == PaddingMode::Adaptive && self.buckets.is_empty() {
            return Err(ShapingError::EmptyBuckets);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Shaper {
    record_sizer: RecordSizer,
    timing_model: TimingModel,
    cover_traffic: CoverTraffic,
}

impl Shaper {
    pub fn new(shaping_config: ShapingConfig, seed: [u8; 32]) -> Result<Self, ShapingError> {
        shaping_config.validate()?;
        Ok(Self {
            record_sizer: RecordSizer::new(
                shaping_config.padding,
                shaping_config.max_record_size,
                shaping_config.quantum,
                shaping_config.buckets,
                Some(domain_separated_seed(&seed, 0x73)),
            )?,
            timing_model: TimingModel::new(
                shaping_config.timing,
                shaping_config.max_delay_ms,
                domain_separated_seed(&seed, 0x74),
            )?,
            cover_traffic: CoverTraffic::new(
                shaping_config.cover_interval_ms,
                shaping_config.max_cover_rate,
                shaping_config.cover_budget,
            ),
        })
    }

    pub fn target_size(&mut self, data_len: usize) -> Result<usize, ShapingError> {
        self.record_sizer.target_size(data_len)
    }

    pub fn observe_received(&mut self, received_target_size: usize) {
        self.record_sizer.observe_received(received_target_size);
        self.timing_model.note_sent();
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn max_record_size(&self) -> usize {
        self.record_sizer.limit()
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn data_frame_limit(&self) -> usize {
        if self.record_sizer.mode() == PaddingMode::Shape {
            self.max_record_size().min(shaping_model::MAX_SIZE)
        } else {
            self.max_record_size()
        }
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn split_target(&self) -> usize {
        self.record_sizer.split_target()
    }

    #[cfg(feature = "crypto")]
    pub(crate) fn note_size(&mut self, size: usize) {
        self.record_sizer.note_size(size);
    }

    #[cfg(feature = "crypto")]
    pub(crate) const fn timing_mode(&self) -> TimingMode {
        self.timing_model.mode()
    }

    pub fn pad(&mut self, plaintext: &mut Vec<u8>) -> Result<(), ShapingError> {
        self.record_sizer.pad(plaintext)
    }

    pub fn next_delay(&mut self) -> Duration {
        self.timing_model.next_delay()
    }

    pub fn note_sent(&mut self) {
        self.timing_model.note_sent();
    }

    pub fn cover_due(&mut self, now_ms: u64, idle: bool) -> bool {
        self.cover_traffic.due(now_ms, idle)
    }

    pub fn charge_cover(&mut self, now_ms: u64, bytes: usize) -> bool {
        self.cover_traffic.charge(now_ms, bytes)
    }
}

fn domain_separated_seed(source_seed: &[u8; 32], domain_tag: u8) -> [u8; 32] {
    let mut separated_seed = *source_seed;
    for seed_byte in &mut separated_seed {
        *seed_byte = seed_byte.wrapping_add(domain_tag);
    }
    separated_seed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    ClientToServer,
    ServerToClient,
}

impl TrafficDirection {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::ClientToServer => b"c2s",
            Self::ServerToClient => b"s2c",
        }
    }
}

#[cfg(feature = "crypto")]
pub fn shape_seed(
    secret: &[u8; 32],
    flow_or_stream_id: u64,
    direction: TrafficDirection,
) -> Result<[u8; 32], ShapingError> {
    let mut expanded = [0u8; 32];
    crate::crypto::hkdf_expand(secret, b"shape", &mut expanded)
        .map_err(|_| ShapingError::SeedDerivation)?;
    let mut data = Vec::new();
    crate::varint::encode_into(flow_or_stream_id, &mut data).map_err(ShapingError::Encode)?;
    data.extend_from_slice(direction.as_bytes());
    crate::crypto::hmac_sha256(&expanded, &data).map_err(|_| ShapingError::SeedDerivation)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingError {
    InvalidMaxRecordSize { size: u32 },
    InvalidQuantum { size: u16 },
    InvalidMaxDelay { ms: u16 },
    EmptyBuckets,
    MissingSeed,
    RecordTooLarge { size: usize, limit: usize },
    TargetTooSmall { target: usize, size: usize },
    ProfileNotOffered { id: u8 },
    ProfileRequired { required: u8, selected: u8 },
    CarrierShape,
    CoverMismatch,
    CoverIncomplete,
    ProfileDirection,
    ProfilePolicyMismatch,
    InvalidPaddingHint { value: u8 },
    InvalidTimingHint { value: u8 },
    UnpaddableGap { bytes_to_fill: usize },
    UnsupportedShapeModel { name: &'static str, version: u16 },
    SeedDerivation,
    Encode(crate::varint::EncodeError),
}
