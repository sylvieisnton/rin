// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aya::maps::{Array, HashMap, Map, MapData, ReusePortSockArray};
use aya::programs::SkReuseport;
use aya::{Ebpf, EbpfLoader};
use tokio::time::interval;

use crate::error::ServerError;

pub(crate) const MAX_ID_LENGTH: usize = 20;
const MAX_WORKERS: usize = 1024;
const MAX_ENTRIES: usize = 4096;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/steer.o"));

type Key = [u8; 1 + MAX_ID_LENGTH];

struct Maps {
    connections: HashMap<MapData, Key, u32>,
    pending: HashMap<MapData, Key, u32>,
    held: Array<MapData, u64>,
    assigned: Array<MapData, u64>,
    released: Array<MapData, u64>,
    releases: Vec<u64>,
    stale: HashSet<Key>,
}

pub(crate) struct Steering {
    maps: Mutex<Maps>,
}

impl Steering {
    pub(crate) fn attach(sockets: &[UdpSocket]) -> Result<Arc<Self>, ServerError> {
        if sockets.is_empty() || sockets.len() > MAX_WORKERS {
            return Err(ServerError::SteeringWorkers);
        }
        let workers = u32::try_from(sockets.len()).map_err(|_| ServerError::SteeringWorkers)?;
        let mut program = EbpfLoader::new()
            .override_global("workers", &workers, true)
            .load(PROGRAM)
            .map_err(ServerError::SteeringLoad)?;

        let mut reuseport = ReusePortSockArray::try_from(take(&mut program, "sockets")?)
            .map_err(ServerError::SteeringMap)?;
        for (index, socket) in (0..workers).zip(sockets) {
            reuseport
                .set(index, socket, 0)
                .map_err(ServerError::SteeringMap)?;
        }
        let maps = Maps {
            connections: hash(&mut program, "connections")?,
            pending: hash(&mut program, "pending")?,
            held: array(&mut program, "held")?,
            assigned: array(&mut program, "assigned")?,
            released: array(&mut program, "released")?,
            releases: vec![0; sockets.len()],
            stale: HashSet::new(),
        };

        let steer: &mut SkReuseport = program
            .program_mut("steer")
            .ok_or(ServerError::SteeringMissing { name: "steer" })?
            .try_into()
            .map_err(ServerError::SteeringProgram)?;
        steer.load().map_err(ServerError::SteeringProgram)?;
        let first = sockets.first().ok_or(ServerError::SteeringWorkers)?;
        steer.attach(first).map_err(ServerError::SteeringProgram)?;

        Ok(Arc::new(Self {
            maps: Mutex::new(maps),
        }))
    }

    pub(crate) fn register(&self, id: &[u8], worker: usize) {
        let (Some(key), Ok(worker)) = (key(id), u32::try_from(worker)) else {
            return;
        };
        if let Err(error) = self.maps().connections.insert(&key, &worker, 0) {
            eprintln!("rin-server: cannot record a connection id: {error}");
        }
    }

    pub(crate) fn forget(&self, id: &[u8]) {
        if let Some(key) = key(id) {
            let _ = self.maps().connections.remove(&key);
        }
    }

    pub(crate) fn settle(&self, id: &[u8]) {
        if let Some(key) = key(id) {
            self.maps().settle(&key);
        }
    }

    pub(crate) fn pending(&self, worker: usize) -> u64 {
        let maps = self.maps();
        let assigned = u32::try_from(worker)
            .ok()
            .and_then(|index| maps.assigned.get(&index, 0).ok())
            .unwrap_or(0);
        assigned.saturating_sub(maps.releases.get(worker).copied().unwrap_or(0))
    }

    pub(crate) fn set_held(&self, worker: usize, held: u64) {
        let Ok(index) = u32::try_from(worker) else {
            return;
        };
        if let Err(error) = self.maps().held.set(index, &held, 0) {
            eprintln!("rin-server: cannot record a worker load: {error}");
        }
    }

    pub(crate) async fn sweep(self: Arc<Self>) {
        let mut ticks = interval(SWEEP_INTERVAL);
        loop {
            ticks.tick().await;
            self.maps().sweep();
        }
    }

    fn maps(&self) -> MutexGuard<'_, Maps> {
        self.maps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Maps {
    fn settle(&mut self, key: &Key) {
        let Ok(worker) = self.pending.get(key, 0) else {
            return;
        };
        if self.pending.remove(key).is_err() {
            return;
        }
        let Some(releases) = usize::try_from(worker)
            .ok()
            .and_then(|index| self.releases.get_mut(index))
        else {
            return;
        };
        *releases += 1;
        if let Err(error) = self.released.set(worker, releases, 0) {
            eprintln!("rin-server: cannot record a worker load: {error}");
        }
    }

    fn sweep(&mut self) {
        let mut pending: HashSet<Key> = self
            .pending
            .keys()
            .take(2 * MAX_ENTRIES)
            .filter_map(Result::ok)
            .collect();
        let expired: Vec<Key> = pending.intersection(&self.stale).copied().collect();
        for key in expired {
            self.settle(&key);
            pending.remove(&key);
        }
        self.stale = pending;
    }
}

fn key(id: &[u8]) -> Option<Key> {
    let mut key = [0; 1 + MAX_ID_LENGTH];
    key[0] = u8::try_from(id.len()).ok()?;
    key.get_mut(1..=id.len())?.copy_from_slice(id);
    Some(key)
}

fn take(program: &mut Ebpf, name: &'static str) -> Result<Map, ServerError> {
    program
        .take_map(name)
        .ok_or(ServerError::SteeringMissing { name })
}

fn hash(program: &mut Ebpf, name: &'static str) -> Result<HashMap<MapData, Key, u32>, ServerError> {
    HashMap::try_from(take(program, name)?).map_err(ServerError::SteeringMap)
}

fn array(program: &mut Ebpf, name: &'static str) -> Result<Array<MapData, u64>, ServerError> {
    Array::try_from(take(program, name)?).map_err(ServerError::SteeringMap)
}
