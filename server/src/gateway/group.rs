// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;

use rin_core::{ErrorCode, GroupFilter, GroupMemberships, IpGroup};

use super::lease::Lease;

pub(super) fn join(
    memberships: &mut GroupMemberships,
    lease: &Lease,
    group: &IpGroup<'_>,
) -> Result<IpAddr, ErrorCode> {
    let denied = ErrorCode::IP_GROUP_NOT_ALLOWED;
    let address = address(group.group).ok_or(denied)?;
    let sources = group
        .sources
        .iter()
        .map(|source| self::address(source))
        .collect::<Option<Vec<_>>>()
        .ok_or(denied)?;
    let allowed = lease.has_family(address)
        && lease
            .config
            .groups
            .iter()
            .any(|prefix| prefix.contains(address));
    let reachable = group.filter != GroupFilter::Include
        || sources.iter().all(|&source| {
            lease
                .config
                .routes
                .iter()
                .any(|route| route.contains(source))
        });
    if !allowed || !reachable {
        return Err(denied);
    }
    memberships.leave(address);
    memberships
        .join_filtered(address, group.filter, sources)
        .map_err(|_| ErrorCode::RESOURCE_LIMIT)?;
    Ok(address)
}

pub(super) fn address(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::from(octets));
    }
    <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from)
}
