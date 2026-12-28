use std::time::Duration;

use super::ShapingError;
use super::padding::{Sampler, exponential_delay};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingMode {
    None,
    Coalesce,
    Jitter,
    Imitate,
    Shape,
}

impl TimingMode {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Coalesce),
            2 => Some(Self::Jitter),
            3 => Some(Self::Imitate),
            4 => Some(Self::Shape),
            _ => None,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Coalesce => 1,
            Self::Jitter => 2,
            Self::Imitate => 3,
            Self::Shape => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TimingModel {
    mode: TimingMode,
    max_delay_ms: u16,
    sampler: Sampler,
    coalesce_window_open: bool,
}

impl TimingModel {
    pub fn new(mode: TimingMode, max_delay_ms: u16, seed: [u8; 32]) -> Result<Self, ShapingError> {
        if max_delay_ms > 250 {
            return Err(ShapingError::InvalidMaxDelay { ms: max_delay_ms });
        }
        Ok(Self {
            mode,
            max_delay_ms,
            sampler: Sampler::new(seed),
            coalesce_window_open: false,
        })
    }

    pub const fn mode(&self) -> TimingMode {
        self.mode
    }

    pub fn next_delay(&mut self) -> Duration {
        let maximum_delay_ms = u64::from(self.max_delay_ms);
        match self.mode {
            TimingMode::None => Duration::ZERO,
            TimingMode::Coalesce => {
                if self.coalesce_window_open {
                    Duration::ZERO
                } else {
                    self.coalesce_window_open = true;
                    Duration::from_millis(maximum_delay_ms)
                }
            }
            TimingMode::Jitter => Duration::from_millis(self.sampler.below(maximum_delay_ms + 1)),
            TimingMode::Imitate => exponential_delay(
                &mut self.sampler,
                maximum_delay_ms,
                maximum_delay_ms as f64 / 4.0,
            ),
            TimingMode::Shape => exponential_delay(
                &mut self.sampler,
                maximum_delay_ms,
                maximum_delay_ms as f64 / 3.0,
            ),
        }
    }

    pub fn note_sent(&mut self) {
        self.coalesce_window_open = false;
    }
}

#[derive(Debug, Clone)]
pub struct CoverTraffic {
    interval_ms: u64,
    max_rate: u32,
    budget: u64,
    spent: u64,
    spent_this_second: u64,
    last_second: u64,
    last_cover_ms: Option<u64>,
}

impl CoverTraffic {
    pub const fn new(interval_ms: u32, max_rate: u32, budget: u64) -> Self {
        Self {
            interval_ms: interval_ms as u64,
            max_rate,
            budget,
            spent: 0,
            spent_this_second: 0,
            last_second: 0,
            last_cover_ms: None,
        }
    }

    pub fn due(&mut self, now_ms: u64, idle: bool) -> bool {
        if !idle || self.max_rate == 0 || self.budget == 0 || self.spent >= self.budget {
            return false;
        }
        let is_due = match self.last_cover_ms {
            None => true,
            Some(last_cover_ms) => now_ms.saturating_sub(last_cover_ms) >= self.interval_ms,
        };
        if is_due {
            self.last_cover_ms = Some(now_ms);
        }
        is_due
    }

    pub fn charge(&mut self, now_ms: u64, bytes: usize) -> bool {
        let charged_bytes = bytes as u64;
        let current_second = now_ms / 1_000;
        if current_second != self.last_second {
            self.last_second = current_second;
            self.spent_this_second = 0;
        }
        if self.spent.saturating_add(charged_bytes) > self.budget {
            return false;
        }
        if self.spent_this_second.saturating_add(charged_bytes) > u64::from(self.max_rate) {
            return false;
        }
        self.spent += charged_bytes;
        self.spent_this_second += charged_bytes;
        true
    }

    pub const fn spent(&self) -> u64 {
        self.spent
    }
}
