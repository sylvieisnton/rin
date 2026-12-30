// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;

use crate::error::ClientError;

const IPV4_ROUTES: &str = "/proc/net/route";
const IPV6_ROUTES: &str = "/proc/net/ipv6_route";
const LOOPBACK_INTERFACE: &str = "lo";
const ROUTE_UP: u32 = 0x0001;
const ROUTE_REJECT: u32 = 0x0200;

struct DefaultRoute<'a> {
    interface: &'a str,
    metric: u32,
}

pub fn default_interface() -> Result<String, ClientError> {
    let ipv4 = fs::read_to_string(IPV4_ROUTES).unwrap_or_default();
    let ipv6 = fs::read_to_string(IPV6_ROUTES).unwrap_or_default();
    preferred(ipv4.lines().filter_map(ipv4_default))
        .or_else(|| preferred(ipv6.lines().filter_map(ipv6_default)))
        .ok_or(ClientError::NoDefaultInterface)
}

fn preferred<'a>(routes: impl Iterator<Item = DefaultRoute<'a>>) -> Option<String> {
    routes
        .min_by_key(|route| route.metric)
        .map(|route| route.interface.to_owned())
}

fn ipv4_default(line: &str) -> Option<DefaultRoute<'_>> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [interface, destination, _, flags, _, _, metric, mask, ..] = fields.as_slice() else {
        return None;
    };
    let flags = u32::from_str_radix(flags, 16).ok()?;
    if *destination != "00000000"
        || *mask != "00000000"
        || *interface == LOOPBACK_INTERFACE
        || flags & ROUTE_UP == 0
        || flags & ROUTE_REJECT != 0
    {
        return None;
    }
    Some(DefaultRoute {
        interface,
        metric: metric.parse().ok()?,
    })
}

fn ipv6_default(line: &str) -> Option<DefaultRoute<'_>> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [
        destination,
        prefix_len,
        _,
        _,
        _,
        metric,
        _,
        _,
        flags,
        interface,
    ] = fields.as_slice()
    else {
        return None;
    };
    let flags = u32::from_str_radix(flags, 16).ok()?;
    if destination.bytes().any(|byte| byte != b'0')
        || *prefix_len != "00"
        || *interface == LOOPBACK_INTERFACE
        || flags & ROUTE_UP == 0
        || flags & ROUTE_REJECT != 0
    {
        return None;
    }
    Some(DefaultRoute {
        interface,
        metric: u32::from_str_radix(metric, 16).ok()?,
    })
}
