use super::{CompletedCover, ProfileId, ShapingConfig, ShapingError};

#[derive(Debug)]
pub struct ProfilePolicy {
    shaping: ShapingConfig,
    seed: [u8; 32],
}

impl ProfilePolicy {
    pub fn new(
        cover: CompletedCover,
        shaping: ShapingConfig,
        seed: [u8; 32],
    ) -> Result<Self, ShapingError> {
        if cover.profile() != shaping.profile {
            return Err(ShapingError::ProfilePolicyMismatch);
        }
        shaping.validate()?;
        Ok(Self { shaping, seed })
    }

    pub const fn profile(&self) -> ProfileId {
        self.shaping.profile
    }

    pub const fn shaping(&self) -> &ShapingConfig {
        &self.shaping
    }

    pub const fn seed(&self) -> [u8; 32] {
        self.seed
    }
}
