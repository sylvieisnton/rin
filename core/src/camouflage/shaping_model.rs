use std::time::Duration;

use super::padding::Sampler;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeModel {
    pub name: &'static str,
    pub version: u16,
}

pub const DEFAULT_SHAPE_MODEL: ShapeModel = ShapeModel {
    name: "rin-shape",
    version: 1,
};

pub(super) const MAX_SIZE: usize = 1500;

pub(super) fn size(sampler: &mut Sampler, previous_size: usize) -> usize {
    let pick = sampler.next_u64();
    let bulk_weight = if previous_size >= 1_000 { 3 } else { 1 };
    if pick & 3 < bulk_weight {
        1400 + ((pick >> 2) % (MAX_SIZE as u64 - 1400 + 1)) as usize
    } else {
        [64, 128, 256, 512][((pick >> 2) & 3) as usize]
    }
}

pub(super) fn gap(sampler: &mut Sampler, max_ms: u16) -> Duration {
    let weight = [0, 1, 2, 4, 8, 16, 32, 64][sampler.below(8) as usize];
    Duration::from_millis(u64::from(max_ms) * weight / 64)
}
