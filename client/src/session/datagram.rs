// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc;

use super::driver::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowKind {
    Udp,
    Ip { max_datagram_size: Option<u32> },
}

pub(super) struct Outgoing {
    pub(super) flow_id: u64,
    pub(super) payload: Vec<u8>,
}

pub(super) struct Registered {
    pub(super) payload_limit: usize,
    pub(super) incoming: mpsc::Receiver<Vec<u8>>,
}

pub struct DatagramSender {
    flow_id: u64,
    payload_limit: Arc<AtomicUsize>,
    outgoing: mpsc::Sender<Outgoing>,
}

impl DatagramSender {
    pub fn payload_limit(&self) -> usize {
        self.payload_limit.load(Ordering::Relaxed)
    }

    pub(crate) fn limit_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.payload_limit)
    }

    pub fn send(&self, payload: Vec<u8>) {
        let _ = self.outgoing.try_send(Outgoing {
            flow_id: self.flow_id,
            payload,
        });
    }
}

pub struct DatagramReceiver {
    flow_id: u64,
    commands: mpsc::UnboundedSender<Command>,
    incoming: mpsc::Receiver<Vec<u8>>,
}

impl DatagramReceiver {
    pub async fn receive(&mut self) -> Option<Vec<u8>> {
        self.incoming.recv().await
    }

    pub(crate) fn try_receive(&mut self) -> Option<Vec<u8>> {
        self.incoming.try_recv().ok()
    }
}

impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Retire {
            flow_id: self.flow_id,
        });
    }
}

pub(super) fn flow(
    flow_id: u64,
    registered: Registered,
    outgoing: mpsc::Sender<Outgoing>,
    commands: mpsc::UnboundedSender<Command>,
) -> (DatagramSender, DatagramReceiver) {
    let sender = DatagramSender {
        flow_id,
        payload_limit: Arc::new(AtomicUsize::new(registered.payload_limit)),
        outgoing,
    };
    let receiver = DatagramReceiver {
        flow_id,
        commands,
        incoming: registered.incoming,
    };
    (sender, receiver)
}
