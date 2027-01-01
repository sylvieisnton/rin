// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::env;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use btls::rand::rand_bytes;
use rin_core::{
    DEFAULT_RETRY_COOKIE_LIFETIME, RetrySettings, VerifiedClient, issue_retry_cookie,
    verify_retry_cookie,
};

use crate::error::ServerError;

const UNLIMITED_LOOPBACK_VARIABLE: &str = "RIN_UNLIMITED_LOOPBACK";
const MAX_CONNECTIONS_PER_ADDRESS: u32 = 64;
const CONNECTION_BURST: u32 = 32;
const CONNECTIONS_PER_SECOND: u32 = 8;
const RETRY_THRESHOLD: usize = 64;
const MAX_TRACKED_ADDRESSES: usize = 16_384;
const RATE_INTERVAL: Duration = Duration::from_millis(1000 / CONNECTIONS_PER_SECOND as u64);
const BURST_TOLERANCE: Duration = RATE_INTERVAL.saturating_mul(CONNECTION_BURST - 1);
const IPV6_PREFIX_MASK: u128 = !0 << 64;

struct Source {
    connections: u32,
    next: Instant,
}

pub(crate) struct Admission {
    sources: Mutex<HashMap<IpAddr, Source>>,
    handshakes: AtomicUsize,
    retry_secret: [u8; 32],
    revoked: HashSet<String>,
    unlimited_loopback: bool,
}

impl Admission {
    pub(crate) fn new(revoked: &[String]) -> Result<Self, ServerError> {
        let mut retry_secret = [0; 32];
        rand_bytes(&mut retry_secret).map_err(ServerError::Random)?;
        Ok(Self {
            sources: Mutex::default(),
            handshakes: AtomicUsize::new(0),
            retry_secret,
            revoked: revoked.iter().cloned().collect(),
            unlimited_loopback: env::var_os(UNLIMITED_LOOPBACK_VARIABLE)
                .is_some_and(|value| value == "1"),
        })
    }

    pub(crate) fn admit(self: &Arc<Self>, address: IpAddr) -> Option<ConnectionGuard> {
        if self.unlimited_loopback && address.to_canonical().is_loopback() {
            return Some(ConnectionGuard {
                admission: Arc::clone(self),
                address: source_address(address),
            });
        }
        let address = source_address(address);
        let now = Instant::now();
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if sources.len() >= MAX_TRACKED_ADDRESSES && !sources.contains_key(&address) {
            sources.retain(|_, source| source.connections > 0 || source.next > now);
            if sources.len() >= MAX_TRACKED_ADDRESSES {
                return None;
            }
        }
        let source = sources.entry(address).or_insert(Source {
            connections: 0,
            next: now,
        });
        let scheduled = source.next.max(now);
        if source.connections >= MAX_CONNECTIONS_PER_ADDRESS || scheduled - now > BURST_TOLERANCE {
            return None;
        }
        source.connections += 1;
        source.next = scheduled + RATE_INTERVAL;
        Some(ConnectionGuard {
            admission: Arc::clone(self),
            address,
        })
    }

    pub(crate) fn begin_handshake(self: &Arc<Self>, address: IpAddr) -> HandshakeGuard {
        let pending = self.handshakes.fetch_add(1, Ordering::Relaxed);
        let retry = (pending >= RETRY_THRESHOLD).then(|| RetrySettings {
            secret: self.retry_secret.to_vec(),
            address: match address.to_canonical() {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            },
            max_age: DEFAULT_RETRY_COOKIE_LIFETIME,
        });
        HandshakeGuard {
            admission: Arc::clone(self),
            retry,
        }
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.handshakes.load(Ordering::Relaxed) >= RETRY_THRESHOLD
    }

    pub(crate) fn issue_cookie(
        &self,
        peer: SocketAddr,
        binding: &[u8; 32],
        now: u64,
    ) -> Option<Vec<u8>> {
        issue_retry_cookie(&self.retry_secret, &peer_bytes(peer), binding, now).ok()
    }

    pub(crate) fn verify_cookie(
        &self,
        peer: SocketAddr,
        binding: &[u8; 32],
        now: u64,
        cookie: &[u8],
    ) -> bool {
        verify_retry_cookie(
            &self.retry_secret,
            &peer_bytes(peer),
            binding,
            now,
            DEFAULT_RETRY_COOKIE_LIFETIME,
            cookie,
        )
        .is_ok()
    }

    pub(crate) fn is_revoked(&self, client: &VerifiedClient) -> bool {
        matches!(
            client,
            VerifiedClient::Token { claims, .. }
                if claims.json_tid.as_ref().is_some_and(|id| self.revoked.contains(id))
        )
    }
}

fn peer_bytes(peer: SocketAddr) -> Vec<u8> {
    let mut bytes = match peer.ip().to_canonical() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    bytes.extend_from_slice(&peer.port().to_be_bytes());
    bytes
}

fn source_address(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & IPV6_PREFIX_MASK))
        }
        address => address,
    }
}

pub(crate) struct ConnectionGuard {
    admission: Arc<Admission>,
    address: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut sources = self
            .admission
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(source) = sources.get_mut(&self.address) else {
            return;
        };
        source.connections = source.connections.saturating_sub(1);
        if source.connections == 0 && source.next <= Instant::now() {
            sources.remove(&self.address);
        }
    }
}

pub(crate) struct HandshakeGuard {
    admission: Arc<Admission>,
    retry: Option<RetrySettings>,
}

impl HandshakeGuard {
    pub(crate) fn retry(&self) -> Option<RetrySettings> {
        self.retry.clone()
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.admission.handshakes.fetch_sub(1, Ordering::Relaxed);
    }
}
