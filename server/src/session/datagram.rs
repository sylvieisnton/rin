// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::future;

use rin_core::{DatagramError, IpDelivery, IpFlow, Session, SessionError, StreamId};
use tokio::sync::mpsc;

use crate::carrier::DatagramLink;
use crate::services::{Datagram, DatagramFlow, DatagramSender, FlowKind};

const QUEUED_DATAGRAMS: usize = 256;
const GENERATION_HEADROOM: usize = 3;

pub(super) enum DatagramEvent {
    Received(Vec<u8>),
    Queued {
        permit: mpsc::OwnedPermit<Vec<u8>>,
        datagram: Datagram,
    },
}

pub(super) struct Carrier {
    sender: mpsc::Sender<Vec<u8>>,
    receiver: mpsc::Receiver<Vec<u8>>,
    queued: mpsc::Receiver<Datagram>,
}

impl Carrier {
    pub(super) fn new(link: DatagramLink) -> (Self, mpsc::Sender<Datagram>) {
        let (queue, queued) = mpsc::channel(QUEUED_DATAGRAMS);
        let carrier = Self {
            sender: link.sender,
            receiver: link.receiver,
            queued,
        };
        (carrier, queue)
    }

    pub(super) async fn event(&mut self) -> DatagramEvent {
        let Self {
            sender,
            receiver,
            queued,
        } = self;
        let outgoing = async {
            let permit = sender.clone().reserve_owned().await.ok()?;
            let datagram = queued.recv().await?;
            Some(DatagramEvent::Queued { permit, datagram })
        };
        tokio::select! {
            Some(record) = receiver.recv() => DatagramEvent::Received(record),
            Some(event) = outgoing => event,
            else => future::pending().await,
        }
    }
}

pub(super) fn send(
    session: &mut Session,
    permit: mpsc::OwnedPermit<Vec<u8>>,
    datagram: &Datagram,
) -> Result<(), SessionError> {
    match session.send_datagram(datagram.flow_id, &datagram.payload) {
        Ok(record) => {
            permit.send(record);
            Ok(())
        }
        Err(SessionError::Datagram(DatagramError::KeyUpdateRequired)) => {
            session.key_update().map(drop)
        }
        Err(SessionError::Datagram(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) struct Flows {
    queue: Option<mpsc::Sender<Datagram>>,
    incoming: BTreeMap<u64, mpsc::Sender<Vec<u8>>>,
}

impl Flows {
    pub(super) const fn new(queue: Option<mpsc::Sender<Datagram>>) -> Self {
        Self {
            queue,
            incoming: BTreeMap::new(),
        }
    }

    pub(super) fn register(
        &mut self,
        session: &mut Session,
        stream_id: StreamId,
        flow_id: u64,
        kind: FlowKind,
    ) -> Option<DatagramFlow> {
        let queue = self.queue.clone()?;
        match kind {
            FlowKind::Udp(delivery) => {
                session.register_udp_datagram_flow(stream_id, flow_id, delivery, None)
            }
            FlowKind::Ip => {
                let flow = IpFlow {
                    flow_id,
                    lease: "",
                    delivery: IpDelivery::Datagram,
                };
                session.register_ip_datagram_flow(stream_id, flow, None)
            }
        }
        .ok()?;
        let payload_limit = session
            .datagram_payload_limit(flow_id)
            .and_then(|limit| limit.checked_sub(GENERATION_HEADROOM));
        let Some(payload_limit) = payload_limit else {
            session.retire_datagram_flow(flow_id);
            return None;
        };
        let (deliver, incoming) = mpsc::channel(QUEUED_DATAGRAMS);
        self.incoming.insert(flow_id, deliver);
        Some(DatagramFlow {
            sender: DatagramSender::new(flow_id, payload_limit, queue),
            incoming,
        })
    }

    pub(super) fn deliver(&self, flow_id: u64, payload: Vec<u8>) {
        if let Some(incoming) = self.incoming.get(&flow_id) {
            let _ = incoming.try_send(payload);
        }
    }

    pub(super) fn retire_closed(&mut self, session: &mut Session) {
        self.incoming.retain(|&flow_id, incoming| {
            let is_open = !incoming.is_closed();
            if !is_open {
                session.retire_datagram_flow(flow_id);
            }
            is_open
        });
    }
}
