// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::env;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::sync::mpsc::{self as std_mpsc, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
use nix::unistd::Pid;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::admission::{Admission, ConnectionGuard};
use crate::carrier::accept_stream;
use crate::error::ServerError;
use crate::https;
use crate::listener::{MAX_CONNECTIONS, SHUTDOWN_TIMEOUT, Shared};
use crate::quic::Endpoint;
use crate::rtc::{self, Offer, QUEUED_OFFERS, Rejection};
use crate::steer::Steering;

const UNLIMITED_CONNECTIONS_VARIABLE: &str = "RIN_UNLIMITED_CONNECTIONS";
const LISTEN_BACKLOG: i32 = 1024;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const CURRENT_THREAD: Pid = Pid::from_raw(0);

#[derive(Clone, Copy)]
pub(crate) enum Service {
    Https,
    Stream,
}

pub(crate) type Listeners = Vec<(StdTcpListener, Service)>;

pub(crate) fn available_cores() -> io::Result<Vec<usize>> {
    let allowed = sched_getaffinity(CURRENT_THREAD)?;
    let mut cores = Vec::new();
    for core in 0..CpuSet::count() {
        if allowed.is_set(core)? {
            cores.push(core);
        }
    }
    Ok(cores)
}

pub(crate) fn listen(
    address: SocketAddr,
    service: Service,
    workers: &mut [Listeners],
) -> Result<SocketAddr, ServerError> {
    let bind_error = |error| ServerError::Bind { address, error };
    drop(StdTcpListener::bind(address).map_err(bind_error)?);
    let mut local = address;
    for listeners in workers {
        let listener = listen_shared(local).map_err(bind_error)?;
        local = listener.local_addr().map_err(bind_error)?;
        listeners.push((listener, service));
    }
    Ok(local)
}

fn listen_shared(address: SocketAddr) -> io::Result<StdTcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    Ok(socket.into())
}

pub(crate) struct Balance {
    held: Mutex<Vec<u64>>,
    steering: Option<Arc<Steering>>,
}

impl Balance {
    fn new(workers: usize, steering: Option<Arc<Steering>>) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(vec![0; workers]),
            steering,
        })
    }

    fn assign(self: &Arc<Self>) -> Slot {
        let mut held = self.held();
        let worker = held
            .iter()
            .enumerate()
            .min_by_key(|&(worker, &held)| held + self.pending(worker))
            .map_or(0, |(worker, _)| worker);
        self.take(&mut held, worker)
    }

    pub(crate) fn claim(self: &Arc<Self>, worker: usize) -> Slot {
        self.take(&mut self.held(), worker)
    }

    fn take(self: &Arc<Self>, held: &mut [u64], worker: usize) -> Slot {
        if let Some(count) = held.get_mut(worker) {
            *count += 1;
            self.publish(worker, *count);
        }
        Slot {
            balance: Arc::clone(self),
            worker,
        }
    }

    fn pending(&self, worker: usize) -> u64 {
        self.steering
            .as_ref()
            .map_or(0, |steering| steering.pending(worker))
    }

    fn publish(&self, worker: usize, held: u64) {
        if let Some(steering) = &self.steering {
            steering.set_held(worker, held);
        }
    }

    fn held(&self) -> MutexGuard<'_, Vec<u64>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct Slot {
    balance: Arc<Balance>,
    worker: usize,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.balance.held();
        if let Some(count) = held.get_mut(self.worker) {
            *count = count.saturating_sub(1);
            self.balance.publish(self.worker, *count);
        }
    }
}

struct Connection {
    stream: StdTcpStream,
    peer: IpAddr,
    service: Service,
    _permit: OwnedSemaphorePermit,
    _admitted: ConnectionGuard,
    _slot: Slot,
}

impl Connection {
    async fn serve(self, dispatch: Arc<Dispatch>, stopping: watch::Receiver<bool>) {
        let Ok(stream) = TcpStream::from_std(self.stream) else {
            return;
        };
        let _ = match self.service {
            Service::Https => https::serve(stream, self.peer, dispatch, stopping).await,
            Service::Stream => {
                serve_stream(stream, self.peer, Arc::clone(&dispatch.shared), stopping).await
            }
        };
    }
}

async fn serve_stream(
    stream: TcpStream,
    address: IpAddr,
    shared: Arc<Shared>,
    stopping: watch::Receiver<bool>,
) -> Result<(), ServerError> {
    let stream = shared.tls.accept_direct(stream).await?;
    let (sender, receiver) = accept_stream(Box::new(stream));
    shared
        .sessions
        .serve(sender, receiver, None, address, stopping, None)
        .await;
    Ok(())
}

pub(crate) struct Dispatch {
    pub(crate) connections: Arc<Semaphore>,
    pub(crate) admission: Arc<Admission>,
    pub(crate) shared: Arc<Shared>,
    pub(crate) balance: Arc<Balance>,
    inboxes: Vec<mpsc::UnboundedSender<Connection>>,
    offers: Vec<mpsc::Sender<Offer>>,
}

impl Dispatch {
    pub(crate) async fn offer(&self, offer: &[u8], address: IpAddr) -> Result<String, Rejection> {
        let sdp = std::str::from_utf8(offer)
            .map_err(|_| Rejection::Invalid)?
            .to_owned();
        let admitted = self.admission.admit(address).ok_or(Rejection::Busy)?;
        let permit = Arc::clone(&self.connections)
            .try_acquire_owned()
            .map_err(|_| Rejection::Busy)?;
        let slot = self.balance.assign();
        let inbox = self.offers.get(slot.worker).ok_or(Rejection::Busy)?;
        let (reply, answer) = oneshot::channel();
        inbox
            .try_send(Offer {
                sdp,
                address,
                admitted,
                permit,
                slot,
                reply,
            })
            .map_err(|_| Rejection::Busy)?;
        answer
            .await
            .map_err(|_| Rejection::Busy)?
            .ok_or(Rejection::Invalid)
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, service: Service) {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("rin-server: accept failed: {error}");
                    sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            };
            let Some(admitted) = self.admission.admit(peer.ip()) else {
                continue;
            };
            let Ok(permit) = Arc::clone(&self.connections).acquire_owned().await else {
                return;
            };
            let Ok(stream) = stream.into_std() else {
                continue;
            };
            let slot = self.balance.assign();
            if let Some(inbox) = self.inboxes.get(slot.worker) {
                let _ = inbox.send(Connection {
                    stream,
                    peer: peer.ip(),
                    service,
                    _permit: permit,
                    _admitted: admitted,
                    _slot: slot,
                });
            }
        }
    }
}

struct Worker {
    index: usize,
    core: usize,
    listeners: Listeners,
    endpoint: Option<Endpoint>,
    signaled: Option<(rtc::Endpoint, mpsc::Receiver<Offer>)>,
    inbox: mpsc::UnboundedReceiver<Connection>,
    dispatch: Arc<Dispatch>,
    stopping: watch::Receiver<bool>,
}

impl Worker {
    fn run(self, ready: SyncSender<io::Result<()>>) {
        let runtime =
            pin(self.core).and_then(|()| Builder::new_current_thread().enable_all().build());
        match runtime {
            Ok(runtime) => runtime.block_on(self.serve(ready)),
            Err(error) => {
                let _ = ready.send(Err(error));
            }
        }
    }

    async fn serve(mut self, ready: SyncSender<io::Result<()>>) {
        let mut acceptors = JoinSet::new();
        for (listener, service) in self.listeners {
            let listener = match TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            acceptors.spawn(Arc::clone(&self.dispatch).accept(listener, service));
        }
        let mut connections = JoinSet::new();
        if let Some(endpoint) = self.endpoint {
            let dispatch = Arc::clone(&self.dispatch);
            match endpoint.start(self.index, dispatch, self.stopping.clone()) {
                Ok(endpoint) => {
                    connections.spawn(endpoint);
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            }
        }
        if let Some((endpoint, offers)) = self.signaled {
            let dispatch = Arc::clone(&self.dispatch);
            match endpoint.start(offers, dispatch, self.stopping.clone()) {
                Ok(endpoint) => {
                    connections.spawn(endpoint);
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            }
        }
        let _ = ready.send(Ok(()));

        loop {
            tokio::select! {
                _ = self.stopping.changed() => break,
                Some(_) = connections.join_next() => {}
                Some(connection) = self.inbox.recv() => {
                    let dispatch = Arc::clone(&self.dispatch);
                    connections.spawn(connection.serve(dispatch, self.stopping.clone()));
                }
            }
        }

        acceptors.shutdown().await;
        let drained = async { while connections.join_next().await.is_some() {} };
        let _ = timeout(SHUTDOWN_TIMEOUT, drained).await;
        connections.shutdown().await;
    }
}

fn pin(core: usize) -> io::Result<()> {
    let mut cores = CpuSet::new();
    cores.set(core)?;
    sched_setaffinity(CURRENT_THREAD, &cores)?;
    Ok(())
}

pub(crate) struct Pool {
    stop: watch::Sender<bool>,
    finished: mpsc::Receiver<()>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Pool {
    pub(crate) fn start(
        cores: &[usize],
        listeners: Vec<Listeners>,
        endpoints: Vec<Endpoint>,
        signaled: Vec<rtc::Endpoint>,
        steering: Option<Arc<Steering>>,
        admission: Arc<Admission>,
        shared: Arc<Shared>,
    ) -> Result<Self, ServerError> {
        let (stop, stopping) = watch::channel(false);
        let (finish, finished) = mpsc::channel(1);
        let (ready, started) = std_mpsc::sync_channel(cores.len());
        let (inboxes, queues): (Vec<_>, Vec<_>) =
            cores.iter().map(|_| mpsc::unbounded_channel()).unzip();
        let (offers, signaled): (Vec<_>, Vec<_>) = signaled
            .into_iter()
            .map(|endpoint| {
                let (sender, receiver) = mpsc::channel(QUEUED_OFFERS);
                (sender, (endpoint, receiver))
            })
            .unzip();
        let dispatch = Arc::new(Dispatch {
            connections: Arc::new(Semaphore::new(connection_limit())),
            admission,
            shared,
            balance: Balance::new(cores.len(), steering),
            inboxes,
            offers,
        });

        let mut threads = Vec::with_capacity(cores.len());
        let mut endpoints = endpoints.into_iter();
        let mut signaled = signaled.into_iter();
        for (index, ((&core, listeners), inbox)) in
            cores.iter().zip(listeners).zip(queues).enumerate()
        {
            let worker = Worker {
                index,
                core,
                listeners,
                endpoint: endpoints.next(),
                signaled: signaled.next(),
                inbox,
                dispatch: Arc::clone(&dispatch),
                stopping: stopping.clone(),
            };
            let ready = ready.clone();
            let finish = finish.clone();
            let thread = thread::Builder::new()
                .name(format!("rin-worker-{core}"))
                .spawn(move || {
                    let _finish = finish;
                    worker.run(ready);
                })
                .map_err(ServerError::Worker)?;
            threads.push(thread);
        }
        drop(ready);
        for _ in cores {
            started
                .recv()
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()))
                .map_err(ServerError::Worker)?;
        }
        Ok(Self {
            stop,
            finished,
            threads,
        })
    }

    pub(crate) async fn stop(mut self) {
        self.stop.send_replace(true);
        while self.finished.recv().await.is_some() {}
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

fn connection_limit() -> usize {
    if env::var_os(UNLIMITED_CONNECTIONS_VARIABLE).is_some_and(|value| value == "1") {
        return Semaphore::MAX_PERMITS;
    }
    MAX_CONNECTIONS
}
