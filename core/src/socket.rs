use std::net::{IpAddr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn parse(input: &str) -> Option<Self> {
        match input {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const ANY: Self = Self {
        start: 0,
        end: u16::MAX,
    };

    pub fn parse(input: &str) -> Result<Self, SocketRuleError> {
        let (start, end) = match input.split_once('-') {
            Some((start, end)) => (start, end),
            None => (input, input),
        };
        if start.is_empty()
            || end.is_empty()
            || !start.bytes().all(|byte| byte.is_ascii_digit())
            || !end.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(SocketRuleError::InvalidPort);
        }
        let start = start
            .parse::<u16>()
            .map_err(|_| SocketRuleError::InvalidPort)?;
        let end = end
            .parse::<u16>()
            .map_err(|_| SocketRuleError::InvalidPort)?;
        if start > end {
            return Err(SocketRuleError::InvalidPortRange);
        }
        Ok(Self { start, end })
    }

    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Any,
    Hostname(String),
    Address(IpAddr),
    Cidr { base: IpAddr, prefix: u8 },
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, SocketRuleError> {
        if input.is_empty() {
            return Err(SocketRuleError::EmptyTarget);
        }
        if input == "*" {
            return Ok(Self::Any);
        }
        if let Some((address, prefix)) = input.split_once('/') {
            let base = address
                .parse::<IpAddr>()
                .map_err(|_| SocketRuleError::InvalidAddress)?;
            return Self::cidr(base, prefix);
        }
        if let Ok(address) = input.parse::<IpAddr>() {
            return Ok(Self::Address(address));
        }
        if valid_hostname(input) {
            return Ok(Self::Hostname(input.to_ascii_lowercase()));
        }
        Err(SocketRuleError::InvalidHostname)
    }

    fn cidr(base: IpAddr, prefix: &str) -> Result<Self, SocketRuleError> {
        if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(SocketRuleError::InvalidPrefix);
        }
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| SocketRuleError::InvalidPrefix)?;
        let max = match base {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(SocketRuleError::InvalidPrefix);
        }
        Ok(Self::Cidr { base, prefix })
    }

    fn matches(&self, target: &SocketTarget<'_>) -> bool {
        match (self, target) {
            (Self::Any, _) => true,
            (Self::Hostname(expected), SocketTarget::Hostname(actual)) => {
                expected.eq_ignore_ascii_case(actual)
            }
            (Self::Address(expected), SocketTarget::Address(actual)) => expected == actual,
            (Self::Cidr { base, prefix }, SocketTarget::Address(actual)) => {
                cidr_matches(*base, *prefix, *actual)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketTarget<'a> {
    Hostname(&'a str),
    Address(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRule {
    pub protocol: Protocol,
    pub target: Target,
    pub port: PortRange,
}

impl SocketRule {
    pub fn parse(input: &str) -> Result<Self, SocketRuleError> {
        let (protocol, rest) = input
            .split_once('/')
            .ok_or(SocketRuleError::MissingProtocol)?;
        let protocol = Protocol::parse(protocol).ok_or(SocketRuleError::UnknownProtocol)?;
        if rest.is_empty() {
            return Err(SocketRuleError::EmptyTarget);
        }
        let (target, port) = parse_target_port(rest)?;
        Ok(Self {
            protocol,
            target,
            port,
        })
    }

    pub fn matches(&self, protocol: Protocol, target: &SocketTarget<'_>, port: u16) -> bool {
        self.protocol == protocol && self.target.matches(target) && self.port.contains(port)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketRules {
    rules: Vec<SocketRule>,
}

impl SocketRules {
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn parse(rules: &[String]) -> Result<Self, SocketRuleError> {
        let rules = rules
            .iter()
            .map(|rule| SocketRule::parse(rule))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { rules })
    }

    pub fn push(&mut self, rule: SocketRule) {
        self.rules.push(rule);
    }

    pub fn matches(&self, protocol: Protocol, target: &SocketTarget<'_>, port: u16) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.matches(protocol, target, port))
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[SocketRule] {
        &self.rules
    }
}

pub fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(valid_label)
}

fn valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn parse_target_port(input: &str) -> Result<(Target, PortRange), SocketRuleError> {
    if let Some(inner) = input.strip_prefix('[') {
        let (address, suffix) = inner
            .split_once(']')
            .ok_or(SocketRuleError::InvalidAddress)?;
        let base = address
            .parse::<Ipv6Addr>()
            .map(IpAddr::V6)
            .map_err(|_| SocketRuleError::InvalidAddress)?;
        let (prefix, port) = split_port(suffix);
        let target = match prefix.strip_prefix('/') {
            Some(prefix) => Target::cidr(base, prefix)?,
            None if prefix.is_empty() => Target::Address(base),
            None => return Err(SocketRuleError::InvalidAddress),
        };
        return Ok((target, port.map_or(Ok(PortRange::ANY), PortRange::parse)?));
    }

    let (target, port) = split_port(input);
    if port.is_some_and(|port| port.contains(':')) {
        return Err(SocketRuleError::InvalidAddress);
    }
    Ok((
        Target::parse(target)?,
        port.map_or(Ok(PortRange::ANY), PortRange::parse)?,
    ))
}

fn split_port(input: &str) -> (&str, Option<&str>) {
    match input.split_once(':') {
        Some((target, port)) => (target, Some(port)),
        None => (input, None),
    }
}

fn cidr_matches(base: IpAddr, prefix: u8, candidate: IpAddr) -> bool {
    match (base, candidate) {
        (IpAddr::V4(base), IpAddr::V4(candidate)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(base) & mask == u32::from(candidate) & mask
        }
        (IpAddr::V6(base), IpAddr::V6(candidate)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(base) & mask == u128::from(candidate) & mask
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRuleError {
    MissingProtocol,
    UnknownProtocol,
    EmptyTarget,
    InvalidHostname,
    InvalidAddress,
    InvalidPrefix,
    InvalidPort,
    InvalidPortRange,
}
