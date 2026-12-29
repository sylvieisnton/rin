use super::{CompletedCover, ProfileId, ShapingConfig, ShapingError};

#[derive(Debug)]
pub struct ProfilePolicy {
    shaping: ShapingConfig,
}

impl ProfilePolicy {
    pub fn new(cover: CompletedCover, shaping: ShapingConfig) -> Result<Self, ShapingError> {
        if cover.profile() != shaping.profile {
            return Err(ShapingError::ProfilePolicyMismatch);
        }
        shaping.validate()?;
        Ok(Self { shaping })
    }

    pub const fn profile(&self) -> ProfileId {
        self.shaping.profile
    }

    pub const fn shaping(&self) -> &ShapingConfig {
        &self.shaping
    }
}
