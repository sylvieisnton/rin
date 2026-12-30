use std::time::Duration;

use crate::varint;

use super::{ShapingError, shaping_model};

const MIN_PADDING_FRAME_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingMode {
    Exact,
    Bounded,
    Adaptive,
    None,
    Shape,
}

impl PaddingMode {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Exact),
            1 => Some(Self::Bounded),
            2 => Some(Self::Adaptive),
            3 => Some(Self::None),
            4 => Some(Self::Shape),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Bounded => 1,
            Self::Adaptive => 2,
            Self::None => 3,
            Self::Shape => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeBucket {
    pub size: u32,
    pub weight: u16,
}

impl SizeBucket {
    pub const fn new(size: u32, weight: u16) -> Self {
        Self { size, weight }
    }
}

pub const DEFAULT_BUCKETS: [SizeBucket; 7] = [
    SizeBucket::new(64, 8),
    SizeBucket::new(128, 8),
    SizeBucket::new(256, 6),
    SizeBucket::new(512, 4),
    SizeBucket::new(1024, 3),
    SizeBucket::new(1400, 5),
    SizeBucket::new(1500, 4),
];

#[derive(Debug, Clone)]
pub struct RecordSizer {
    mode: PaddingMode,
    max_record_size: u32,
    quantum: u16,
    buckets: Vec<SizeBucket>,
    sampler: Sampler,
    last_target_size: usize,
}

impl RecordSizer {
    pub fn new(
        mode: PaddingMode,
        max_record_size: u32,
        quantum: u16,
        buckets: Vec<SizeBucket>,
        seed: Option<[u8; 32]>,
    ) -> Result<Self, ShapingError> {
        validate_max_record_size(max_record_size)?;
        if !(64..=4096).contains(&quantum) || u32::from(quantum) > max_record_size {
            return Err(ShapingError::InvalidQuantum { size: quantum });
        }
        if mode == PaddingMode::Adaptive && buckets.is_empty() {
            return Err(ShapingError::EmptyBuckets);
        }
        if matches!(mode, PaddingMode::Adaptive | PaddingMode::Shape) && seed.is_none() {
            return Err(ShapingError::MissingSeed);
        }
        Ok(Self {
            mode,
            max_record_size,
            quantum,
            buckets,
            sampler: Sampler::new(seed.unwrap_or([0; 32])),
            last_target_size: 0,
        })
    }

    pub const fn mode(&self) -> PaddingMode {
        self.mode
    }

    pub fn target_size(&mut self, data_len: usize) -> Result<usize, ShapingError> {
        let maximum_record_size = self.max_record_size as usize;
        if data_len > maximum_record_size {
            return Err(ShapingError::RecordTooLarge {
                size: data_len,
                limit: maximum_record_size,
            });
        }
        let quantum = self.quantum as usize;
        let sampled_target = match self.mode {
            PaddingMode::Exact => maximum_record_size,
            PaddingMode::Bounded => {
                let rounded_up = data_len.max(1).div_ceil(quantum).saturating_mul(quantum);
                if rounded_up <= maximum_record_size {
                    rounded_up
                } else {
                    let largest_quantum_multiple_within_limit =
                        maximum_record_size / quantum * quantum;
                    if largest_quantum_multiple_within_limit >= data_len {
                        largest_quantum_multiple_within_limit
                    } else {
                        maximum_record_size
                    }
                }
            }
            PaddingMode::Adaptive => {
                let sampled_bucket_size = self.sample_bucket() as usize;
                if sampled_bucket_size >= data_len {
                    sampled_bucket_size.min(maximum_record_size)
                } else {
                    self.buckets
                        .iter()
                        .map(|bucket| bucket.size as usize)
                        .filter(|bucket_size| *bucket_size >= data_len)
                        .min()
                        .unwrap_or(maximum_record_size)
                        .min(maximum_record_size)
                }
            }
            PaddingMode::None => data_len,
            PaddingMode::Shape => shaping_model::size(&mut self.sampler, self.last_target_size)
                .max(data_len)
                .min(maximum_record_size),
        };
        let target = skip_unpaddable_gap(data_len, sampled_target, quantum, maximum_record_size);
        self.last_target_size = target;
        Ok(target)
    }

    pub fn observe_received(&mut self, received_target_size: usize) {
        match self.mode {
            PaddingMode::Adaptive => {
                let _ = self.sample_bucket();
            }
            PaddingMode::Shape => {
                shaping_model::size(&mut self.sampler, self.last_target_size);
            }
            PaddingMode::Exact | PaddingMode::Bounded | PaddingMode::None => {}
        }
        self.last_target_size = received_target_size;
    }

    pub fn pad(&mut self, plaintext: &mut Vec<u8>) -> Result<(), ShapingError> {
        let target = self.target_size(plaintext.len())?;
        pad_to(plaintext, target)
    }

    #[cfg(feature = "crypto")]
    pub(super) const fn limit(&self) -> usize {
        self.max_record_size as usize
    }

    #[cfg(feature = "crypto")]
    pub(super) fn split_target(&self) -> usize {
        if self.mode == PaddingMode::Shape {
            shaping_model::size(&mut self.sampler.clone(), self.last_target_size).min(self.limit())
        } else {
            self.limit()
        }
    }

    #[cfg(feature = "crypto")]
    pub(super) fn note_size(&mut self, size: usize) {
        self.last_target_size = size;
    }

    fn sample_bucket(&mut self) -> u32 {
        let total_weight: u64 = self
            .buckets
            .iter()
            .map(|bucket| u64::from(bucket.weight))
            .sum();
        if total_weight == 0 {
            return self.buckets.first().map_or(0, |bucket| bucket.size);
        }
        let mut remaining_weight_pick = self.sampler.below(total_weight);
        for bucket in &self.buckets {
            let bucket_weight = u64::from(bucket.weight);
            if remaining_weight_pick < bucket_weight {
                return bucket.size;
            }
            remaining_weight_pick -= bucket_weight;
        }
        self.buckets.last().map_or(0, |bucket| bucket.size)
    }
}

fn skip_unpaddable_gap(
    data_len: usize,
    target: usize,
    quantum: usize,
    maximum_record_size: usize,
) -> usize {
    let bytes_to_fill = target.saturating_sub(data_len);
    if bytes_to_fill == 0 || bytes_to_fill >= MIN_PADDING_FRAME_SIZE {
        return target;
    }
    let bumped_target = target.saturating_add(quantum);
    if bumped_target <= maximum_record_size {
        bumped_target
    } else {
        data_len
    }
}

pub fn pad_to(plaintext: &mut Vec<u8>, target: usize) -> Result<(), ShapingError> {
    if target < plaintext.len() {
        return Err(ShapingError::TargetTooSmall {
            target,
            size: plaintext.len(),
        });
    }
    let bytes_to_fill = target - plaintext.len();
    if bytes_to_fill == 0 {
        return Ok(());
    }
    if bytes_to_fill < MIN_PADDING_FRAME_SIZE {
        return Err(ShapingError::UnpaddableGap { bytes_to_fill });
    }
    if let Some(single_frame_body_len) = single_padding_frame_body_len(bytes_to_fill) {
        return push_padding_frame(plaintext, single_frame_body_len);
    }
    for extra in MIN_PADDING_FRAME_SIZE..2 * MIN_PADDING_FRAME_SIZE {
        if let Some(body_len) = bytes_to_fill
            .checked_sub(extra)
            .and_then(single_padding_frame_body_len)
        {
            push_padding_frame(plaintext, extra - MIN_PADDING_FRAME_SIZE)?;
            return push_padding_frame(plaintext, body_len);
        }
    }
    Err(ShapingError::UnpaddableGap { bytes_to_fill })
}

fn single_padding_frame_body_len(bytes_to_fill: usize) -> Option<usize> {
    let mut candidate_body_len = bytes_to_fill.saturating_sub(MIN_PADDING_FRAME_SIZE);
    for _ in 0..8 {
        let frame_overhead = 3 + varint::encoded_len(candidate_body_len as u64);
        if frame_overhead + candidate_body_len == bytes_to_fill {
            return Some(candidate_body_len);
        }
        if frame_overhead >= bytes_to_fill {
            return None;
        }
        candidate_body_len = bytes_to_fill - frame_overhead;
    }
    None
}

fn push_padding_frame(plaintext: &mut Vec<u8>, body_len: usize) -> Result<(), ShapingError> {
    plaintext.push(0x00);
    plaintext.push(0x00);
    plaintext.push(0x00);
    varint::encode_into(body_len as u64, plaintext).map_err(ShapingError::Encode)?;
    plaintext.resize(plaintext.len() + body_len, 0);
    Ok(())
}

pub(crate) fn validate_max_record_size(size: u32) -> Result<(), ShapingError> {
    if (1024..=1_048_576).contains(&size) {
        Ok(())
    } else {
        Err(ShapingError::InvalidMaxRecordSize { size })
    }
}

#[cfg(feature = "crypto")]
#[derive(Debug, Clone)]
pub(crate) struct Sampler {
    seed: [u8; 32],
    block_counter: u64,
    current_block: [u8; 32],
    offset_in_block: usize,
}

#[cfg(feature = "crypto")]
impl Sampler {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            block_counter: 0,
            current_block: [0; 32],
            offset_in_block: 32,
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        if self.offset_in_block > 24 {
            let mut hash_input = [0u8; 40];
            hash_input[..32].copy_from_slice(&self.seed);
            hash_input[32..].copy_from_slice(&self.block_counter.to_be_bytes());
            self.current_block = crate::crypto::sha256(&hash_input);
            self.block_counter = self.block_counter.wrapping_add(1);
            self.offset_in_block = 0;
        }
        let mut next_bytes = [0u8; 8];
        next_bytes
            .copy_from_slice(&self.current_block[self.offset_in_block..self.offset_in_block + 8]);
        self.offset_in_block += 8;
        u64::from_be_bytes(next_bytes)
    }
}

#[cfg(not(feature = "crypto"))]
#[derive(Debug, Clone)]
pub(crate) struct Sampler {
    state: u64,
}

#[cfg(not(feature = "crypto"))]
impl Sampler {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        let mut folded_state: u64 = 0x9E37_79B9_7F4A_7C15;
        for chunk_index in 0..4 {
            let chunk_start = chunk_index * 8;
            let mut chunk_bytes = [0u8; 8];
            chunk_bytes.copy_from_slice(&seed[chunk_start..chunk_start + 8]);
            folded_state = folded_state
                .wrapping_add(u64::from_le_bytes(chunk_bytes))
                .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        Self {
            state: folded_state | 1,
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed_value = self.state;
        mixed_value = (mixed_value ^ (mixed_value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed_value = (mixed_value ^ (mixed_value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed_value ^ (mixed_value >> 31)
    }
}

impl Sampler {
    pub(crate) fn below(&mut self, limit: u64) -> u64 {
        if limit == 0 {
            0
        } else {
            self.next_u64() % limit
        }
    }

    pub(crate) fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

pub(crate) fn exponential_delay(sampler: &mut Sampler, max_ms: u64, mean_ms: f64) -> Duration {
    if max_ms == 0 {
        return Duration::ZERO;
    }
    let unit_value = sampler.unit().max(f64::MIN_POSITIVE);
    let delay_ms = (-unit_value.ln() * mean_ms).min(max_ms as f64);
    Duration::from_millis(delay_ms as u64)
}
