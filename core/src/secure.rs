use std::sync::Arc;

use crate::carrier::{MAX_RECORD_HEADER_SIZE, PROTECTED_RECORD_OVERHEAD};
use crate::codec::{ReadError, Reader};
use crate::crypto::{
    AeadKey, CryptoError, aead_encrypt, aead_open, derive_direction_keys, flow_keys,
};
use crate::error::ErrorCode;
use crate::record::{Record, RecordType};
use crate::varint::{self, EncodeError};

pub const DATAGRAM_RECORD_TYPE: u8 = RecordType::DATAGRAM.to_u8();
pub const AEAD_TAG_SIZE: usize = PROTECTED_RECORD_OVERHEAD;

const KEY_UPDATE_RECORD_THRESHOLD: u64 = (1 << 23) - 2;
const KEY_UPDATE_BYTE_THRESHOLD: u64 = (1 << 36) - (1 << 21);

#[derive(Clone)]
pub struct RecordCipher {
    next_secret: [u8; 32],
    key: Arc<AeadKey>,
    init_vect: [u8; 12],
    generation: u32,
    sequence: u64,
    protected_bytes: u64,
}

pub struct SealJob {
    key: Arc<AeadKey>,
    nonce: [u8; 12],
    ty: RecordType,
    plaintext: Vec<u8>,
}

impl SealJob {
    pub const fn ty(&self) -> RecordType {
        self.ty
    }

    pub fn plaintext_len(&self) -> usize {
        self.plaintext.len()
    }

    pub fn seal(self) -> Result<Vec<u8>, SecureError> {
        let ciphertext_len = self.plaintext.len() + AEAD_TAG_SIZE;
        let mut record =
            Vec::with_capacity(1 + varint::encoded_len(ciphertext_len as u64) + ciphertext_len);
        record.push(self.ty.to_u8());
        varint::encode_into(ciphertext_len as u64, &mut record)?;
        let header_len = record.len();
        record.extend_from_slice(&self.plaintext);
        let mut header = [0; MAX_RECORD_HEADER_SIZE];
        header[..header_len].copy_from_slice(&record[..header_len]);
        self.key
            .seal_in_place(&self.nonce, &header[..header_len], &mut record, header_len)?;
        Ok(record)
    }
}

pub struct OpenJob {
    key: Arc<AeadKey>,
    nonce: [u8; 12],
    ty: RecordType,
    generation: u32,
    record: Vec<u8>,
    header_len: usize,
}

impl OpenJob {
    pub fn open(mut self) -> Result<OpenedBuffer, SecureError> {
        let (header, body) = self.record.split_at_mut(self.header_len);
        let length = self.key.open_in_place(&self.nonce, header, body)?;
        let plaintext = &body[..length];
        let mut key_update = None;
        match self.ty.to_u8() {
            value if value == RecordType::FINISHED.to_u8() => {
                if length != 32 {
                    return Err(SecureError::InvalidFinishedLength { len: length });
                }
            }
            value if value == RecordType::APPLICATION.to_u8() => {
                if length == 0 {
                    return Err(SecureError::EmptyApplication);
                }
            }
            value if value == RecordType::KEY_UPDATE.to_u8() => {
                let Ok(bytes) = <[u8; 4]>::try_from(plaintext) else {
                    return Err(SecureError::InvalidKeyUpdateLength { len: length });
                };
                let generation = u32::from_be_bytes(bytes);
                let expected = self
                    .generation
                    .checked_add(1)
                    .ok_or(SecureError::GenerationOverflow)?;
                if generation != expected {
                    return Err(SecureError::UnexpectedGeneration {
                        expected,
                        actual: generation,
                    });
                }
                key_update = Some(generation);
            }
            _ => {
                return Err(SecureError::NotProtected {
                    ty: self.ty.to_u8(),
                });
            }
        }
        Ok(OpenedBuffer {
            ty: self.ty,
            key_update,
            record: self.record,
            start: self.header_len,
            length,
        })
    }
}

pub struct OpenedBuffer {
    ty: RecordType,
    key_update: Option<u32>,
    record: Vec<u8>,
    start: usize,
    length: usize,
}

impl OpenedBuffer {
    pub const fn ty(&self) -> RecordType {
        self.ty
    }

    pub const fn key_update(&self) -> Option<u32> {
        self.key_update
    }

    pub fn plaintext(&self) -> &[u8] {
        &self.record[self.start..self.start + self.length]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedRecord {
    Payload { ty: RecordType, plaintext: Vec<u8> },
    KeyUpdate { generation: u32 },
}

impl RecordCipher {
    pub fn new(secret: [u8; 32]) -> Result<Self, SecureError> {
        let keys = derive_direction_keys(&secret, 0)?;
        Ok(Self {
            next_secret: keys.next_secret,
            key: Arc::new(AeadKey::new(&keys.key)?),
            init_vect: keys.init_vect,
            generation: 0,
            sequence: 0,
            protected_bytes: 0,
        })
    }

    pub const fn generation(&self) -> u32 {
        self.generation
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn needs_key_update(&self) -> bool {
        self.sequence >= KEY_UPDATE_RECORD_THRESHOLD
            || self.protected_bytes >= KEY_UPDATE_BYTE_THRESHOLD
    }

    pub fn encrypt(
        &mut self,
        ty: RecordType,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SecureError> {
        let record = self.prepare_seal(ty, plaintext.to_vec())?.seal()?;
        out.extend_from_slice(&record);
        Ok(())
    }

    pub fn prepare_seal(
        &mut self,
        ty: RecordType,
        plaintext: Vec<u8>,
    ) -> Result<SealJob, SecureError> {
        if ty.to_u8() == RecordType::KEY_UPDATE.to_u8() {
            return Err(SecureError::WrongRecordType {
                expected: RecordType::APPLICATION.to_u8(),
                actual: ty.to_u8(),
            });
        }
        if !ty.is_protected() {
            return Err(SecureError::NotProtected { ty: ty.to_u8() });
        }
        validate_plaintext(ty, &plaintext)?;
        self.seal_job(ty, plaintext)
    }

    pub fn encrypt_key_update(&mut self, out: &mut Vec<u8>) -> Result<u32, SecureError> {
        let (job, generation) = self.prepare_key_update()?;
        out.extend_from_slice(&job.seal()?);
        Ok(generation)
    }

    pub fn prepare_key_update(&mut self) -> Result<(SealJob, u32), SecureError> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(SecureError::GenerationOverflow)?;
        let job = self.seal_job(RecordType::KEY_UPDATE, generation.to_be_bytes().to_vec())?;
        self.advance_to(generation)?;
        Ok((job, generation))
    }

    pub fn open(&mut self, record: Record<'_>) -> Result<OpenedRecord, SecureError> {
        let mut bytes = Vec::new();
        record.encode(&mut bytes)?;
        let header_len = bytes.len() - record.body().len();
        let opened = self.open_job(record.ty(), bytes, header_len)?.open()?;
        self.commit_open(record.ty())?;
        Ok(match opened.key_update() {
            Some(generation) => OpenedRecord::KeyUpdate { generation },
            None => OpenedRecord::Payload {
                ty: opened.ty(),
                plaintext: opened.plaintext().to_vec(),
            },
        })
    }

    pub fn prepare_open(&mut self, record: Vec<u8>) -> Result<OpenJob, SecureError> {
        let mut reader = Reader::new(&record);
        let ty = RecordType::from_u8(reader.read_u8()?);
        let declared = reader.read_varint()?;
        if declared != reader.remaining() as u64 {
            return Err(SecureError::Truncated);
        }
        let header_len = record.len() - reader.remaining();
        let job = self.open_job(ty, record, header_len)?;
        self.commit_open(ty)?;
        Ok(job)
    }

    fn open_job(
        &self,
        ty: RecordType,
        record: Vec<u8>,
        header_len: usize,
    ) -> Result<OpenJob, SecureError> {
        if !ty.is_protected() {
            return Err(SecureError::NotProtected { ty: ty.to_u8() });
        }
        if self.sequence == u64::MAX {
            return Err(SecureError::SequenceExhausted);
        }
        Ok(OpenJob {
            key: Arc::clone(&self.key),
            nonce: record_nonce(&self.init_vect, self.sequence),
            ty,
            generation: self.generation,
            record,
            header_len,
        })
    }

    fn commit_open(&mut self, ty: RecordType) -> Result<(), SecureError> {
        self.sequence += 1;
        if ty.to_u8() != RecordType::KEY_UPDATE.to_u8() {
            return Ok(());
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(SecureError::GenerationOverflow)?;
        self.advance_to(generation)
    }

    fn seal_job(&mut self, ty: RecordType, plaintext: Vec<u8>) -> Result<SealJob, SecureError> {
        if self.sequence == u64::MAX {
            return Err(SecureError::SequenceExhausted);
        }
        let ciphertext_len = plaintext
            .len()
            .checked_add(AEAD_TAG_SIZE)
            .ok_or(SecureError::RecordTooLarge)?;
        let job = SealJob {
            key: Arc::clone(&self.key),
            nonce: record_nonce(&self.init_vect, self.sequence),
            ty,
            plaintext,
        };
        self.sequence += 1;
        self.protected_bytes = self.protected_bytes.saturating_add(ciphertext_len as u64);
        Ok(job)
    }

    fn advance_to(&mut self, generation: u32) -> Result<(), SecureError> {
        let expected = self
            .generation
            .checked_add(1)
            .ok_or(SecureError::GenerationOverflow)?;
        if generation != expected {
            return Err(SecureError::UnexpectedGeneration {
                expected,
                actual: generation,
            });
        }
        let keys = derive_direction_keys(&self.next_secret, generation)?;
        self.next_secret = keys.next_secret;
        self.key = Arc::new(AeadKey::new(&keys.key)?);
        self.init_vect = keys.init_vect;
        self.generation = generation;
        self.sequence = 0;
        self.protected_bytes = 0;
        Ok(())
    }
}

fn validate_plaintext(ty: RecordType, plaintext: &[u8]) -> Result<(), SecureError> {
    let ty = ty.to_u8();
    if ty == RecordType::FINISHED.to_u8() && plaintext.len() != 32 {
        return Err(SecureError::InvalidFinishedLength {
            len: plaintext.len(),
        });
    }
    if ty == RecordType::APPLICATION.to_u8() && plaintext.is_empty() {
        return Err(SecureError::EmptyApplication);
    }
    Ok(())
}

fn record_nonce(init_vect: &[u8; 12], sequence: u64) -> [u8; 12] {
    let mut nonce = *init_vect;
    let sequence = sequence.to_be_bytes();
    for (byte, pad) in nonce[4..].iter_mut().zip(sequence) {
        *byte ^= pad;
    }
    nonce
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramRecord<'a> {
    flow_id: u64,
    generation: u64,
    packet_number: u32,
    ciphertext: &'a [u8],
}

impl<'a> DatagramRecord<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, SecureError> {
        let mut reader = Reader::new(input);
        let ty = reader.read_u8()?;
        if ty != DATAGRAM_RECORD_TYPE {
            return Err(SecureError::WrongDatagramType { ty });
        }
        let flow_id = reader.read_varint()?;
        let generation = reader.read_varint()?;
        let packet_number = reader.read_exact(4)?;
        let packet_number = u32::from_be_bytes([
            packet_number[0],
            packet_number[1],
            packet_number[2],
            packet_number[3],
        ]);
        let ciphertext = reader.rest();
        if ciphertext.len() < AEAD_TAG_SIZE {
            return Err(SecureError::CiphertextTooShort {
                len: ciphertext.len(),
            });
        }
        Ok(Self {
            flow_id,
            generation,
            packet_number,
            ciphertext,
        })
    }

    pub const fn flow_id(&self) -> u64 {
        self.flow_id
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn packet_number(&self) -> u32 {
        self.packet_number
    }

    pub const fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }

    pub fn header(&self) -> Result<Vec<u8>, SecureError> {
        let mut header = Vec::new();
        encode_datagram_header(
            &mut header,
            self.flow_id,
            self.generation,
            self.packet_number,
        )?;
        Ok(header)
    }

    pub fn open(&self, flow_key: &[u8; 32], flow_iv: &[u8; 12]) -> Result<Vec<u8>, SecureError> {
        let header = self.header()?;
        let nonce = datagram_nonce(flow_iv, self.packet_number);
        aead_open(flow_key, &nonce, &header, self.ciphertext).map_err(SecureError::from)
    }
}

pub fn encrypt_datagram(
    flow_id: u64,
    generation: u64,
    packet_number: u32,
    flow_key: &[u8; 32],
    flow_iv: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, SecureError> {
    let mut out = Vec::new();
    encode_datagram_header(&mut out, flow_id, generation, packet_number)?;
    let nonce = datagram_nonce(flow_iv, packet_number);
    let ciphertext = aead_encrypt(flow_key, &nonce, &out, plaintext)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_datagram(
    record: &DatagramRecord<'_>,
    flow_key: &[u8; 32],
    flow_iv: &[u8; 12],
    replay: &mut ReplayWindow,
) -> Result<Vec<u8>, SecureError> {
    if !replay.accepts(record.packet_number) {
        return Err(SecureError::Replay);
    }
    let plaintext = record.open(flow_key, flow_iv)?;
    replay.mark(record.packet_number);
    Ok(plaintext)
}

pub fn datagram_flow_keys(
    datagram_secret: &[u8; 32],
    flow_id: u64,
) -> Result<([u8; 32], [u8; 12]), SecureError> {
    let keys = flow_keys(datagram_secret, flow_id)?;
    Ok((keys.key, keys.init_vect))
}

fn encode_datagram_header(
    out: &mut Vec<u8>,
    flow_id: u64,
    generation: u64,
    packet_number: u32,
) -> Result<(), SecureError> {
    out.push(DATAGRAM_RECORD_TYPE);
    varint::encode_into(flow_id, out)?;
    varint::encode_into(generation, out)?;
    out.extend_from_slice(&packet_number.to_be_bytes());
    Ok(())
}

fn datagram_nonce(init_vect: &[u8; 12], packet_number: u32) -> [u8; 12] {
    let mut nonce = *init_vect;
    let packet_number = packet_number.to_be_bytes();
    for (byte, pad) in nonce[8..].iter_mut().zip(packet_number) {
        *byte ^= pad;
    }
    nonce
}

const REPLAY_WINDOW_SIZE: u32 = 2048;
const REPLAY_WORDS: usize = (REPLAY_WINDOW_SIZE / u64::BITS + 1) as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    highest: Option<u32>,
    bitmap: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            highest: None,
            bitmap: [0; REPLAY_WORDS],
        }
    }

    pub fn accepts(&self, packet_number: u32) -> bool {
        let Some(highest) = self.highest else {
            return true;
        };
        if packet_number > highest {
            return true;
        }
        highest - packet_number < REPLAY_WINDOW_SIZE
            && self.bitmap[Self::word(packet_number)] & Self::bit(packet_number) == 0
    }

    pub fn mark(&mut self, packet_number: u32) {
        if !self.accepts(packet_number) {
            return;
        }
        if let Some(highest) = self.highest {
            if packet_number > highest {
                if packet_number - highest >= REPLAY_WINDOW_SIZE {
                    self.bitmap.fill(0);
                } else {
                    let previous_word = highest / u64::BITS;
                    let current_word = packet_number / u64::BITS;
                    for word in previous_word + 1..=current_word {
                        self.bitmap[word as usize % REPLAY_WORDS] = 0;
                    }
                }
                self.highest = Some(packet_number);
            }
        } else {
            self.highest = Some(packet_number);
        }
        self.bitmap[Self::word(packet_number)] |= Self::bit(packet_number);
    }

    const fn word(packet_number: u32) -> usize {
        (packet_number / u64::BITS) as usize % REPLAY_WORDS
    }

    const fn bit(packet_number: u32) -> u64 {
        1 << (packet_number % u64::BITS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureError {
    Truncated,
    NonCanonicalVarint,
    ExceedsLimit,
    Encode(EncodeError),
    Crypto(CryptoError),
    NotProtected { ty: u8 },
    WrongRecordType { expected: u8, actual: u8 },
    WrongDatagramType { ty: u8 },
    EmptyApplication,
    InvalidFinishedLength { len: usize },
    InvalidKeyUpdateLength { len: usize },
    UnexpectedGeneration { expected: u32, actual: u32 },
    GenerationOverflow,
    SequenceExhausted,
    RecordTooLarge,
    CiphertextTooShort { len: usize },
    Replay,
}

impl SecureError {
    pub const fn code(self) -> Option<ErrorCode> {
        match self {
            Self::Crypto(_) => Some(ErrorCode::CRYPTO),
            Self::NotProtected { .. }
            | Self::WrongRecordType { .. }
            | Self::WrongDatagramType { .. }
            | Self::EmptyApplication
            | Self::InvalidFinishedLength { .. }
            | Self::InvalidKeyUpdateLength { .. }
            | Self::UnexpectedGeneration { .. }
            | Self::GenerationOverflow
            | Self::SequenceExhausted => Some(ErrorCode::PROTOCOL),
            Self::Truncated
            | Self::NonCanonicalVarint
            | Self::ExceedsLimit
            | Self::Encode(_)
            | Self::RecordTooLarge
            | Self::CiphertextTooShort { .. }
            | Self::Replay => None,
        }
    }
}

impl From<ReadError> for SecureError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Truncated => Self::Truncated,
            ReadError::NonCanonicalVarint => Self::NonCanonicalVarint,
            ReadError::ExceedsLimit => Self::ExceedsLimit,
        }
    }
}

impl From<EncodeError> for SecureError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

impl From<CryptoError> for SecureError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}
