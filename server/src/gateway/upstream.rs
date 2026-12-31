// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::task;
use tokio::time::sleep;

use crate::error::ServerError;

use super::config::GatewayConfig;
use super::rollback::{HostCommand, Journal};
use super::routes::{cidr, family};

const TABLE_BASE: u32 = 21_000;
const RULE_PRIORITY: &str = "21000";
const UNREACHABLE_METRIC: &str = "4278198272";
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub(super) struct Upstream {
    interface: String,
    table: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Tunnel {
    upstream: Upstream,
    families: Vec<&'static str>,
    mtu: u16,
}

impl Tunnel {
    pub(super) fn new(upstream: &Upstream, addresses: &[IpAddr], mtu: u16) -> Self {
        let mut families: Vec<_> = addresses.iter().map(|&address| family(address)).collect();
        families.sort_unstable();
        families.dedup();
        Self {
            upstream: upstream.clone(),
            families,
            mtu,
        }
    }

    pub(super) async fn establish(&self) -> bool {
        let tunnel = self.clone();
        task::spawn_blocking(move || tunnel.carries_mtu() && tunnel.route())
            .await
            .unwrap_or(false)
    }

    pub(crate) async fn lost(&self) {
        loop {
            sleep(CHECK_INTERVAL).await;
            let tunnel = self.clone();
            let alive = task::spawn_blocking(move || tunnel.carries_mtu() && tunnel.routed())
                .await
                .unwrap_or(false);
            if !alive {
                return;
            }
        }
    }

    fn carries_mtu(&self) -> bool {
        let link = HostCommand::new(
            "ip",
            ["-o", "link", "show", "dev", &self.upstream.interface],
        )
        .run();
        let Ok(link) = link else {
            return false;
        };
        let link = String::from_utf8_lossy(&link);
        let up = link
            .split_ascii_whitespace()
            .find_map(|word| word.strip_prefix('<')?.strip_suffix('>'))
            .is_some_and(|flags| {
                let mut has_up = false;
                for flag in flags.split(',') {
                    if flag == "NO-CARRIER" {
                        return false;
                    }
                    if flag == "UP" {
                        has_up = true;
                    }
                }
                has_up
            });
        if !up {
            return false;
        }
        let mut words = link.split_ascii_whitespace();
        words
            .find(|&word| word == "mtu")
            .and_then(|_| words.next())
            .and_then(|mtu| mtu.parse::<u32>().ok())
            .is_some_and(|mtu| mtu >= u32::from(self.mtu))
    }

    fn route(&self) -> bool {
        self.families.iter().all(|family| {
            HostCommand::new(
                "ip",
                [
                    family,
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &self.upstream.interface,
                    "table",
                    &self.upstream.table,
                ],
            )
            .run()
            .is_ok()
        })
    }

    fn routed(&self) -> bool {
        self.families.iter().all(|family| {
            HostCommand::new(
                "ip",
                [
                    family,
                    "route",
                    "show",
                    "table",
                    &self.upstream.table,
                    "dev",
                    &self.upstream.interface,
                ],
            )
            .run()
            .is_ok_and(|routes| !routes.is_empty())
        })
    }
}

pub(super) fn install(
    journal: &mut Journal,
    config: &GatewayConfig,
) -> Result<BTreeMap<String, Upstream>, ServerError> {
    let mut upstreams = BTreeMap::new();
    for lease in config.leases.values() {
        let Some(interface) = &lease.upstream else {
            continue;
        };
        let next = TABLE_BASE + u32::try_from(upstreams.len()).unwrap_or_default();
        let upstream = upstreams
            .entry(interface.clone())
            .or_insert_with(|| Upstream {
                interface: interface.clone(),
                table: next.to_string(),
            });
        for &address in &lease.addresses {
            isolate(journal, address, &upstream.table)?;
        }
    }
    Ok(upstreams)
}

fn isolate(journal: &mut Journal, address: IpAddr, table: &str) -> Result<(), ServerError> {
    let family = family(address);
    let source = cidr(address);
    let rule = |action| {
        HostCommand::new(
            "ip",
            [
                family,
                "rule",
                action,
                "from",
                &source,
                "table",
                table,
                "priority",
                RULE_PRIORITY,
            ],
        )
    };
    let _ = rule("del").run();
    journal.apply(&rule("add"), Some(rule("del")))?;
    journal.apply(
        &HostCommand::new(
            "ip",
            [
                family,
                "route",
                "replace",
                "unreachable",
                "default",
                "table",
                table,
                "metric",
                UNREACHABLE_METRIC,
            ],
        ),
        Some(HostCommand::new(
            "ip",
            [family, "route", "flush", "table", table],
        )),
    )
}
