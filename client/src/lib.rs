// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

#![deny(unsafe_code)]

pub mod browser;
pub mod carrier;
pub mod config;
pub mod credentials;
pub mod discovery;
pub mod error;
pub mod interface;
pub mod services;
pub mod session;
pub mod tls;
pub mod vpn;

pub use carrier::{CLOSE_TIMEOUT, CarrierReceiver, CarrierSender, DIAL_TIMEOUT, Dialed, dial};
pub use config::{
    AuthConfig, CarrierKind, Config, Endpoint, MAX_CONFIG_SIZE, ProfileSettings, Scheme, Trust,
    VpnConfig,
};
pub use credentials::load_credentials;
pub use discovery::{DISCOVERY_PATH, DISCOVERY_TIMEOUT, MAX_REDIRECTS, ServerTrust, resolve_trust};
pub use error::ClientError;
pub use interface::default_interface;
pub use services::{
    Capabilities, Destination, MAX_UDP_ASSOCIATIONS, ServiceReceiver, TcpAdapter, UdpAdapter,
    UdpReceiver, UdpSender, connect_tcp, connect_udp, query_capabilities,
};
pub use session::{
    DRAIN_TIMEOUT, HANDSHAKE_TIMEOUT, Requirements, SessionHandle, StreamReceiver, StreamSender,
    connect,
};
pub use tls::{Alpn, TlsClient, connect_plaintext};
pub use vpn::{HostInterface, SETUP_TIMEOUT, dns::resolve_domains, run_tunnel};
