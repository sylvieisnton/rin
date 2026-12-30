// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rin_core::params::{
    FEATURE_IP, FEATURE_IP_DATAGRAM, FEATURE_IP_MULTICAST, FEATURE_UDP_DELIVERY_MODES, Param,
    SessionParams,
};
use rin_core::{Protocol, Service, ServiceId};

use crate::policy::Access;

const SERVICE_VERSION: u16 = 1;

#[derive(Default)]
pub(crate) struct Offer {
    pub(crate) services: Vec<ServiceId>,
    pub(crate) features: u64,
}

impl Offer {
    pub(crate) fn new(access: &Access, peer_features: u64, gateway: bool, datagrams: bool) -> Self {
        let mut services = Vec::new();
        let mut features = 0;
        if access.allows_protocol(Protocol::Tcp) {
            services.push(ServiceId::TCP);
        }
        if access.allows_protocol(Protocol::Udp) {
            services.push(ServiceId::UDP);
            features |= FEATURE_UDP_DELIVERY_MODES;
        }
        if gateway && access.has_leases() && peer_features & FEATURE_IP != 0 {
            services.push(ServiceId::IP);
            features |= FEATURE_IP | FEATURE_IP_MULTICAST;
            if datagrams {
                features |= FEATURE_IP_DATAGRAM;
            }
        }
        services.push(ServiceId::CAPABILITIES);
        Self {
            services,
            features: features & peer_features,
        }
    }

    pub(crate) fn push_services(&self, params: &mut SessionParams<'_>) {
        for service in &self.services {
            params.push(Param::Service(Service {
                service: service.to_u64(),
                min_version: SERVICE_VERSION,
                max_version: SERVICE_VERSION,
                metadata: &[],
            }));
        }
    }
}
