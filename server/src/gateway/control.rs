// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;
use std::sync::Mutex;

use rin_core::{Capsule, Control, ErrorCode, GroupMemberships, GroupStatus, IpDelivery, IpGroup};

use super::lease::Lease;
use super::{group, lock};

pub(super) fn apply(
    control: &Control<'_>,
    lease: &Lease,
    memberships: &Mutex<GroupMemberships>,
    multicast: bool,
) -> Result<Option<Vec<u8>>, ErrorCode> {
    match control {
        Control::JoinGroup(requested) => Ok(join(requested, lease, memberships, multicast)),
        Control::LeaveGroup(address) => {
            lock(memberships).leave(*address);
            Ok(status(
                *address,
                GroupStatus::Left,
                ErrorCode::NONE,
                lease.mtu,
            ))
        }
        Control::Diagnostic { .. } => Ok(None),
        Control::SetMtu(_) | Control::ConfigUpdate(_) | Control::GroupStatus { .. } => {
            Err(ErrorCode::INVALID_REQUEST)
        }
    }
}

pub(super) fn join(
    requested: &IpGroup<'_>,
    lease: &Lease,
    memberships: &Mutex<GroupMemberships>,
    multicast: bool,
) -> Option<Vec<u8>> {
    join_with_address(requested, lease, memberships, multicast).1
}

pub(super) fn join_with_address(
    requested: &IpGroup<'_>,
    lease: &Lease,
    memberships: &Mutex<GroupMemberships>,
    multicast: bool,
) -> (Option<IpAddr>, Option<Vec<u8>>) {
    let joined = if multicast {
        group::join(&mut lock(memberships), lease, requested)
    } else {
        Err(ErrorCode::IP_GROUP_NOT_ALLOWED)
    };
    match joined {
        Ok(address) => (
            Some(address),
            status(address, GroupStatus::Joined, ErrorCode::NONE, lease.mtu),
        ),
        Err(code) => {
            let outcome = if code == ErrorCode::IP_GROUP_NOT_ALLOWED {
                GroupStatus::Denied
            } else {
                GroupStatus::Error
            };
            let reply = group::address(requested.group)
                .and_then(|address| status(address, outcome, code, lease.mtu));
            (None, reply)
        }
    }
}

pub(super) fn diagnostic(code: ErrorCode, mtu: u16) -> Option<Vec<u8>> {
    encode(
        Control::Diagnostic {
            code: code.to_wire(),
            detail: &[],
        },
        mtu,
    )
}

fn status(group: IpAddr, status: GroupStatus, code: ErrorCode, mtu: u16) -> Option<Vec<u8>> {
    encode(
        Control::GroupStatus {
            group,
            status,
            code: code.to_wire(),
        },
        mtu,
    )
}

fn encode(control: Control<'_>, mtu: u16) -> Option<Vec<u8>> {
    let mut encoded = Vec::new();
    Capsule::Control(control)
        .encode(&mut encoded, IpDelivery::Reliable, mtu)
        .ok()?;
    Some(encoded)
}
