use std::collections::HashMap;
use std::net::IpAddr;

use crate::codec::Reader;
use crate::service::{GroupFilter, IpFamily, ServiceError};
use crate::varint::{self, EncodeError};

pub const MAX_GROUPS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpGroup<'a> {
    pub family: IpFamily,
    pub group: &'a [u8],
    pub filter: GroupFilter,
    pub sources: Vec<&'a [u8]>,
}

struct GroupLayout<'a> {
    family: IpFamily,
    group: &'a [u8],
    filter: GroupFilter,
    sources: &'a [u8],
}

impl<'a> IpGroup<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self, ServiceError> {
        let GroupLayout {
            family,
            group,
            filter,
            sources,
        } = Self::parse_layout(value)?;
        Ok(Self {
            family,
            group,
            filter,
            sources: sources.chunks_exact(family.address_len()).collect(),
        })
    }

    pub(super) fn validate(value: &'a [u8]) -> Result<(), ServiceError> {
        Self::parse_layout(value).map(|_| ())
    }

    fn parse_layout(value: &'a [u8]) -> Result<GroupLayout<'a>, ServiceError> {
        let mut reader = Reader::new(value);
        let family = IpFamily::from_u8(reader.read_u8()?).ok_or(ServiceError::InvalidGroup)?;
        let address_len = family.address_len();
        let group = reader.read_exact(address_len)?;
        if !is_multicast(family, group) {
            return Err(ServiceError::InvalidGroup);
        }
        let filter = GroupFilter::from_u8(reader.read_u8()?).ok_or(ServiceError::InvalidGroup)?;
        let count = reader.read_varint()?;
        let sources = reader.rest();
        if count.checked_mul(address_len as u64) != Some(sources.len() as u64) {
            return Err(ServiceError::InvalidGroup);
        }
        Ok(GroupLayout {
            family,
            group,
            filter,
            sources,
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let address_len = self.family.address_len();
        if !is_multicast(self.family, self.group)
            || self
                .sources
                .iter()
                .any(|source| source.len() != address_len)
        {
            return Err(EncodeError::ValueTooLarge);
        }
        let count = self.sources.len() as u64;
        if count > varint::MAX {
            return Err(EncodeError::ValueTooLarge);
        }
        out.push(self.family.to_u8());
        out.extend_from_slice(self.group);
        out.push(self.filter.to_u8());
        varint::encode_into(count, out)?;
        for source in &self.sources {
            out.extend_from_slice(source);
        }
        Ok(())
    }
}

fn is_multicast(family: IpFamily, address: &[u8]) -> bool {
    if address.len() != family.address_len() {
        return false;
    }
    match family {
        IpFamily::Ipv4 => address[0] & 0xf0 == 0xe0,
        IpFamily::Ipv6 => address[0] == 0xff,
    }
}

#[derive(Debug, Clone, Default)]
pub struct GroupMemberships {
    groups: HashMap<IpAddr, Membership>,
}

#[derive(Debug, Clone)]
struct Membership {
    filter: GroupFilter,
    sources: Vec<IpAddr>,
}

impl GroupMemberships {
    pub fn join(&mut self, group: IpAddr) -> Result<bool, ServiceError> {
        self.join_filtered(group, GroupFilter::Any, Vec::new())
    }

    pub fn join_filtered(
        &mut self,
        group: IpAddr,
        filter: GroupFilter,
        sources: Vec<IpAddr>,
    ) -> Result<bool, ServiceError> {
        if !group.is_multicast()
            || sources
                .iter()
                .any(|source| source.is_ipv4() != group.is_ipv4())
        {
            return Err(ServiceError::InvalidGroup);
        }
        if self.groups.contains_key(&group) {
            return Ok(false);
        }
        if self.groups.len() == MAX_GROUPS {
            return Err(ServiceError::TooManyIpGroups);
        }
        self.groups.insert(group, Membership { filter, sources });
        Ok(true)
    }

    pub fn leave(&mut self, group: IpAddr) -> bool {
        self.groups.remove(&group).is_some()
    }

    pub fn contains(&self, group: IpAddr) -> bool {
        self.groups.contains_key(&group)
    }

    pub fn permits_source(&self, group: IpAddr, source: IpAddr) -> bool {
        self.groups
            .get(&group)
            .is_some_and(|membership| match membership.filter {
                GroupFilter::Any => true,
                GroupFilter::Include => membership.sources.contains(&source),
                GroupFilter::Exclude => !membership.sources.contains(&source),
            })
    }
}
