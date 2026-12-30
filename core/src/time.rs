#[cfg(not(all(target_family = "wasm", feature = "crypto")))]
pub(crate) use std::time::Instant;
#[cfg(all(target_family = "wasm", feature = "crypto"))]
pub(crate) use web_time::Instant;
