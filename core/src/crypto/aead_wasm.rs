use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce, Tag};

use super::CryptoError;
use crate::secure::AEAD_TAG_SIZE;

pub struct AeadKey(ChaCha20Poly1305);

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        ChaCha20Poly1305::new_from_slice(key)
            .map(Self)
            .map_err(|_| CryptoError::InvalidKey)
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
        start: usize,
    ) -> Result<(), CryptoError> {
        let plaintext = buffer.get_mut(start..).ok_or(CryptoError::Aead)?;
        let tag = self
            .0
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, plaintext)
            .map_err(|_| CryptoError::Aead)?;
        buffer.extend_from_slice(&tag);
        Ok(())
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let length = in_out
            .len()
            .checked_sub(AEAD_TAG_SIZE)
            .ok_or(CryptoError::Aead)?;
        let (ciphertext, tag) = in_out.split_at_mut(length);
        self.0
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                aad,
                ciphertext,
                Tag::from_slice(tag),
            )
            .map_err(|_| CryptoError::Aead)?;
        Ok(length)
    }
}
