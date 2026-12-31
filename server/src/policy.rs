// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use rin_core::{Protocol, SocketRuleError, SocketRules, SocketTarget, VerifiedClient};

const SPECIAL_V4: [(Ipv4Addr, u32); 14] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

const GLOBAL_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const NAT64_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);
const SPECIAL_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

pub(crate) struct Egress {
    exceptions: SocketRules,
}

impl Egress {
    pub(crate) const fn new(exceptions: SocketRules) -> Self {
        Self { exceptions }
    }

    pub(crate) fn permits(&self, protocol: Protocol, address: IpAddr, port: u16) -> bool {
        (is_public(address) && !is_local(address))
            || self
                .exceptions
                .matches(protocol, &SocketTarget::Address(address), port)
    }
}

pub(crate) struct Access {
    allow: Option<SocketRules>,
    leases: Vec<String>,
    expiry: Option<u64>,
}

impl Access {
    pub(crate) fn new(client: Option<&VerifiedClient>) -> Result<Self, SocketRuleError> {
        let claims = match client {
            Some(VerifiedClient::Token { claims, .. }) => Some(claims),
            _ => None,
        };
        let rules = claims.and_then(|claims| claims.allow.as_deref());
        let allow = match rules {
            Some(rules) if !rules.is_empty() => Some(SocketRules::parse(rules)?),
            _ => None,
        };
        Ok(Self {
            allow,
            leases: claims
                .and_then(|claims| claims.ip.clone())
                .unwrap_or_default(),
            expiry: claims.map(|claims| claims.expiry),
        })
    }

    pub(crate) const fn has_leases(&self) -> bool {
        !self.leases.is_empty()
    }

    pub(crate) fn allows_lease(&self, name: &str) -> bool {
        self.leases.iter().any(|lease| lease == name)
    }

    pub(crate) const fn expiry(&self) -> Option<u64> {
        self.expiry
    }

    pub(crate) fn allows_protocol(&self, protocol: Protocol) -> bool {
        self.allow
            .as_ref()
            .is_none_or(|allow| allow.rules().iter().any(|rule| rule.protocol == protocol))
    }

    pub(crate) fn allows(&self, protocol: Protocol, target: &SocketTarget<'_>, port: u16) -> bool {
        self.allow
            .as_ref()
            .is_none_or(|allow| allow.matches(protocol, target, port))
    }
}

pub(crate) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    !SPECIAL_V4.iter().any(|&(base, prefix)| {
        let shift = u32::BITS - prefix;
        address.to_bits() >> shift == base.to_bits() >> shift
    })
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let within = |(base, prefix): (Ipv6Addr, u32)| {
        let shift = u128::BITS - prefix;
        address.to_bits() >> shift == base.to_bits() >> shift
    };
    if within(NAT64_V6) {
        let [.., a, b, c, d] = address.octets();
        return is_public_v4(Ipv4Addr::new(a, b, c, d));
    }
    within(GLOBAL_V6) && !SPECIAL_V6.into_iter().any(within)
}

pub(crate) fn is_local(address: IpAddr) -> bool {
    UdpSocket::bind((address, 0)).is_ok()
}
