use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Duration;

use crate::time::Instant;

use crate::codec::{ReadError, Reader};
use crate::error::ErrorCode;
use crate::varint::{self, EncodeError};

use super::{IpPacket, IpPacketError};

const FRAGMENT_TYPE: u8 = 0;
const MAX_REASSEMBLY_PACKETS: usize = 64;
const MAX_REASSEMBLY_BYTES: usize = 1024 * 1024;
const MAX_TRACKED_IDS: usize = 1 << 16;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const EXPIRY_GRANULARITY: Duration = Duration::from_millis(100);
#[cfg(feature = "crypto")]
pub(crate) const MAX_IP_DATAGRAM_PAYLOAD: usize = u16::MAX as usize
    + 1
    + varint::encoded_len(varint::MAX)
    + 2 * varint::encoded_len(u16::MAX as u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpFragment<'a> {
    packet_id: u64,
    total_length: u16,
    offset: u16,
    data: &'a [u8],
}

impl<'a> IpFragment<'a> {
    pub fn parse(input: &'a [u8], mtu: u16) -> Result<Self, FragmentError> {
        let mut reader = Reader::new(input);
        if reader.read_u8()? != FRAGMENT_TYPE {
            return Err(FragmentError::Type);
        }
        let packet_id = reader.read_varint()?;
        let total_length = reader.read_varint()?;
        if total_length > u64::from(mtu) {
            return Err(FragmentError::MtuExceeded);
        }
        let offset = reader.read_varint()?;
        let data = reader.rest();
        if data.is_empty() || offset >= total_length || data.len() as u64 > total_length - offset {
            return Err(FragmentError::Range);
        }
        Ok(Self {
            packet_id,
            total_length: total_length as u16,
            offset: offset as u16,
            data,
        })
    }

    pub fn encode(self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.push(FRAGMENT_TYPE);
        varint::encode_into(self.packet_id, out)?;
        varint::encode_into(u64::from(self.total_length), out)?;
        varint::encode_into(u64::from(self.offset), out)?;
        out.extend_from_slice(self.data);
        Ok(())
    }
}

pub struct IpFragmenter<'a> {
    packet_id: u64,
    packet: &'a [u8],
    chunk_size: usize,
    offset: usize,
}

impl<'a> IpFragmenter<'a> {
    pub fn new(
        packet_id: u64,
        packet: &'a [u8],
        mtu: u16,
        max_payload: usize,
    ) -> Result<Self, FragmentError> {
        if packet.len() > usize::from(mtu) {
            return Err(FragmentError::MtuExceeded);
        }
        if packet_id > varint::MAX || packet.is_empty() {
            return Err(FragmentError::Range);
        }
        let header_len =
            1 + varint::encoded_len(packet_id) + varint::encoded_len(packet.len() as u64);
        let chunk_size = [1, 2, 4]
            .into_iter()
            .filter_map(|offset_len| max_payload.checked_sub(header_len + offset_len))
            .map(|size| size.min(packet.len()))
            .find(|&size| {
                size != 0
                    && header_len + varint::encoded_len(((packet.len() - 1) / size * size) as u64)
                        <= max_payload - size
            })
            .ok_or(FragmentError::DatagramTooSmall)?;
        Ok(Self {
            packet_id,
            packet,
            chunk_size,
            offset: 0,
        })
    }
}

impl<'a> Iterator for IpFragmenter<'a> {
    type Item = IpFragment<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.packet.len() {
            return None;
        }
        let offset = self.offset;
        self.offset = (offset + self.chunk_size).min(self.packet.len());
        Some(IpFragment {
            packet_id: self.packet_id,
            total_length: self.packet.len() as u16,
            offset: offset as u16,
            data: &self.packet[offset..self.offset],
        })
    }
}

#[derive(Default)]
pub struct IpReassembler {
    packets: HashMap<u64, Reassembly>,
    pending_count: usize,
    pending_bytes: usize,
    next_expiry: Option<Instant>,
}

struct Reassembly {
    deadline: Instant,
    pending: Option<PendingPacket>,
}

struct PendingPacket {
    data: Vec<u8>,
    received: Vec<u8>,
    missing: usize,
}

impl PendingPacket {
    fn insert(&mut self, fragment: IpFragment<'_>) -> Result<(), FragmentError> {
        if self.data.len() != usize::from(fragment.total_length) {
            return Err(FragmentError::Conflict);
        }
        for (offset, &byte) in (usize::from(fragment.offset)..).zip(fragment.data) {
            let mask = 1 << (offset % 8);
            let present = &mut self.received[offset / 8];
            if *present & mask == 0 {
                *present |= mask;
                self.data[offset] = byte;
                self.missing -= 1;
            } else if self.data[offset] != byte {
                return Err(FragmentError::Conflict);
            }
        }
        Ok(())
    }

    fn storage(&self) -> usize {
        self.data.len() + self.received.len()
    }
}

impl IpReassembler {
    pub fn receive<'a>(
        &mut self,
        payload: &'a [u8],
        mtu: u16,
        check_ipv4_checksum: bool,
        now: Instant,
    ) -> Result<Option<Cow<'a, [u8]>>, FragmentError> {
        self.expire(now);
        if payload.first() != Some(&FRAGMENT_TYPE) {
            if payload.len() > usize::from(mtu) {
                return Err(FragmentError::MtuExceeded);
            }
            IpPacket::parse(payload, check_ipv4_checksum).map_err(FragmentError::Packet)?;
            return Ok(Some(Cow::Borrowed(payload)));
        }
        let fragment = IpFragment::parse(payload, mtu)?;
        let deadline = now + REASSEMBLY_TIMEOUT;
        if let Some(existing) = self.packets.get_mut(&fragment.packet_id)
            && now >= existing.deadline
        {
            if let Some(packet) = existing.pending.take() {
                self.pending_count -= 1;
                self.pending_bytes -= packet.storage();
                existing.deadline += REASSEMBLY_TIMEOUT;
            }
            if now >= existing.deadline {
                self.packets.remove(&fragment.packet_id);
            }
        }
        let tracked = self.packets.len();
        let entry = match self.packets.entry(fragment.packet_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let len = usize::from(fragment.total_length);
                let bitmap_len = len.div_ceil(8);
                if tracked == MAX_TRACKED_IDS
                    || self.pending_count == MAX_REASSEMBLY_PACKETS
                    || self.pending_bytes + len + bitmap_len > MAX_REASSEMBLY_BYTES
                {
                    return Err(FragmentError::Limit);
                }
                self.pending_count += 1;
                self.pending_bytes += len + bitmap_len;
                self.next_expiry = Some(self.next_expiry.map_or(deadline, |old| old.min(deadline)));
                entry.insert(Reassembly {
                    deadline,
                    pending: Some(PendingPacket {
                        data: vec![0; len],
                        received: vec![0; bitmap_len],
                        missing: len,
                    }),
                })
            }
        };
        let Some(packet) = entry.pending.as_mut() else {
            return Ok(None);
        };
        let result = packet.insert(fragment);
        if result.is_ok() && packet.missing != 0 {
            return Ok(None);
        }
        let Some(packet) = entry.pending.take() else {
            return Ok(None);
        };
        entry.deadline = deadline;
        self.pending_count -= 1;
        self.pending_bytes -= packet.storage();
        result?;
        IpPacket::parse(&packet.data, check_ipv4_checksum).map_err(FragmentError::Packet)?;
        Ok(Some(Cow::Owned(packet.data)))
    }

    pub fn expire(&mut self, now: Instant) {
        if !self.next_expiry.is_some_and(|deadline| now >= deadline) {
            return;
        }
        self.next_expiry = None;
        self.packets.retain(|_, entry| {
            if now >= entry.deadline
                && let Some(packet) = entry.pending.take()
            {
                self.pending_count -= 1;
                self.pending_bytes -= packet.storage();
                entry.deadline += REASSEMBLY_TIMEOUT;
            }
            if now >= entry.deadline {
                return false;
            }
            self.next_expiry = Some(
                self.next_expiry
                    .map_or(entry.deadline, |old| old.min(entry.deadline)),
            );
            true
        });
        self.next_expiry = self
            .next_expiry
            .map(|deadline| deadline.max(now + EXPIRY_GRANULARITY));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentError {
    Read(ReadError),
    Packet(IpPacketError),
    Type,
    MtuExceeded,
    Range,
    DatagramTooSmall,
    Conflict,
    Limit,
}

impl FragmentError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Packet(error) => error.code(),
            Self::MtuExceeded => ErrorCode::IP_MTU_EXCEEDED,
            Self::DatagramTooSmall => ErrorCode::DATAGRAM_TOO_LARGE,
            _ => ErrorCode::REASSEMBLY_FAILED,
        }
    }
}

impl From<ReadError> for FragmentError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}
