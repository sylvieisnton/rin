// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::future;
use std::time::Duration;

use rin_core::{CarrierError, ErrorCode, Session, SessionError, SessionEvent};
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, sleep_until, timeout};

use crate::carrier::{CLOSE_TIMEOUT, CarrierReceiver, CarrierSender};
use crate::discovery::unix_time;
use crate::error::ServerError;

use super::datagram::{self, Carrier, DatagramEvent};
use super::stream::Streams;

const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_TICK: Duration = Duration::from_millis(50);
const MAX_TICK: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct Drain {
    deadline: Instant,
    close_code: ErrorCode,
}

struct Ending {
    close_code: Option<ErrorCode>,
    framing_error: Option<CarrierError>,
    result: Result<(), ServerError>,
}

impl Ending {
    fn close(code: ErrorCode, result: Result<(), ServerError>) -> Self {
        Self {
            close_code: Some(code),
            framing_error: None,
            result,
        }
    }

    fn abort(error: ServerError) -> Self {
        Self {
            close_code: None,
            framing_error: match error {
                ServerError::Carrier(framing_error) => Some(framing_error),
                ServerError::WebSocketFrame => Some(CarrierError::Failed),
                _ => None,
            },
            result: Err(error),
        }
    }

    fn failed(error: SessionError) -> Self {
        let code = match &error {
            SessionError::Secure(_) | SessionError::Crypto(_) => {
                return Self::abort(ServerError::Session(error));
            }
            SessionError::Mux(mux_error) => mux_error.code(),
            SessionError::Frame(frame_error) => frame_error.code(),
            SessionError::Record(_) => ErrorCode::ENCODING,
            _ => ErrorCode::PROTOCOL,
        };
        Self::close(code, Err(ServerError::Session(error)))
    }
}

pub(super) struct Driver {
    session: Session,
    sender: CarrierSender,
    receiver: CarrierReceiver,
    datagrams: Option<Carrier>,
    shutdown: watch::Receiver<bool>,
    streams: Streams,
    outbound: Option<Vec<u8>>,
    pong: Option<u64>,
    cover_interval_ms: u32,
    started: Instant,
    drain: Option<Drain>,
}

impl Driver {
    pub(super) fn new(
        session: Session,
        sender: CarrierSender,
        receiver: CarrierReceiver,
        datagrams: Option<Carrier>,
        streams: Streams,
        cover_interval_ms: u32,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            session,
            sender,
            receiver,
            datagrams,
            shutdown,
            streams,
            outbound: None,
            pong: None,
            cover_interval_ms,
            started: Instant::now(),
            drain: None,
        }
    }

    pub(super) async fn run(mut self) -> Result<(), ServerError> {
        let ending = self.drive().await;
        self.finish(ending).await
    }

    async fn drive(&mut self) -> Ending {
        let tick_period = match self.cover_interval_ms {
            0 => MAX_TICK,
            period => Duration::from_millis(u64::from(period)).clamp(MIN_TICK, MAX_TICK),
        };
        let mut tick = interval(tick_period);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if let Err(error) = self.pump() {
                return Ending::failed(error);
            }
            let delay = self.session.next_send_delay();
            if let Some(drain) = self.drain
                && self.streams.is_empty()
                && self.outbound.is_none()
                && delay.is_none()
            {
                return Ending::close(drain.close_code, Ok(()));
            }
            let idle_deadline = Instant::from_std(self.session.idle_deadline());

            let ending = tokio::select! {
                received = self.receiver.receive(), if self.outbound.is_none() => match received {
                    Ok(Some(record)) => {
                        self.receive(&record).unwrap_or_else(|error| Some(Ending::failed(error)))
                    }
                    Ok(None) => Some(Ending::abort(ServerError::CarrierClosed)),
                    Err(error) => Some(Ending::abort(error)),
                },
                permit = self.sender.reserve(), if self.outbound.is_some() => match permit {
                    Ok(permit) => {
                        if let Some(record) = self.outbound.take() {
                            permit.send(record);
                        }
                        None
                    }
                    Err(error) => Some(Ending::abort(error)),
                },
                event = next_datagram(&mut self.datagrams) => {
                    self.datagram(event).err().map(Ending::failed)
                }
                (stream_id, event) = self.streams.event() => self
                    .streams
                    .handle(&mut self.session, stream_id, event)
                    .err()
                    .map(Ending::failed),
                () = sleep(delay.unwrap_or_default()),
                    if self.outbound.is_none() && delay.is_some_and(|delay| !delay.is_zero()) => None,
                () = sleep_until(idle_deadline) => Some(Ending::close(
                    ErrorCode::IDLE_TIMEOUT,
                    Err(ServerError::IdleTimeout),
                )),
                _ = self.shutdown.changed(), if self.drain.is_none() => {
                    self.go_away().err().map(Ending::failed)
                }
                _ = tick.tick() => self.tick().unwrap_or_else(|error| Some(Ending::failed(error))),
            };
            if let Some(ending) = ending {
                return ending;
            }
        }
    }

    async fn finish(self, ending: Ending) -> Result<(), ServerError> {
        let Self {
            mut session,
            sender,
            mut receiver,
            outbound,
            streams,
            ..
        } = self;
        drop(streams);
        let mut result = ending.result;
        if let Some(code) = ending.close_code
            && session.is_established()
        {
            let flushed = timeout(CLOSE_TIMEOUT, async {
                if let Some(record) = outbound {
                    sender.send(record).await?;
                }
                session.close(code, &[])?;
                while let Some(record) = session.poll_transmit()? {
                    sender.send(record).await?;
                }
                Ok(())
            })
            .await
            .unwrap_or(Err(ServerError::CarrierTimeout));
            result = result.and(flushed);
        }
        let _ = sender.close(ending.framing_error).await;
        receiver.drain().await;
        result
    }

    fn pump(&mut self) -> Result<(), SessionError> {
        if self
            .session
            .next_send_delay()
            .is_none_or(|delay| delay.is_zero())
            && let Some(nonce) = self.pong.take()
        {
            self.session.pong(nonce)?;
        }
        self.streams.pump(&mut self.session);
        if self.outbound.is_none() && self.session.next_send_delay().is_none() {
            self.streams.send_chunk(&mut self.session)?;
        }
        if self.outbound.is_none()
            && self
                .session
                .next_send_delay()
                .is_some_and(|delay| delay.is_zero())
        {
            self.outbound = self.session.poll_transmit()?;
        }
        Ok(())
    }

    fn receive(&mut self, record: &[u8]) -> Result<Option<Ending>, SessionError> {
        let events = self.session.receive(record)?;
        let closed = events.iter().find_map(|event| match event {
            SessionEvent::ConnectionClose { code, .. } => Some(*code),
            _ => None,
        });
        if let Some(code) = closed {
            return Ok(Some(Ending {
                close_code: None,
                framing_error: None,
                result: if code == ErrorCode::NONE {
                    Ok(())
                } else {
                    Err(ServerError::ClosedByPeer { code })
                },
            }));
        }
        for event in events {
            match event {
                SessionEvent::StreamData {
                    stream_id,
                    fin,
                    payload,
                    ..
                } => self
                    .streams
                    .data(&mut self.session, stream_id, payload, fin)?,
                SessionEvent::StreamReset {
                    stream_id,
                    unreceived,
                    ..
                } => {
                    self.streams
                        .reset(&mut self.session, stream_id, unreceived)?;
                }
                SessionEvent::StopSending { stream_id, code } => {
                    self.streams.stop(&mut self.session, stream_id, code)?;
                }
                SessionEvent::DataBlocked { .. } => {
                    self.streams.flush_data_credit(&mut self.session)?;
                }
                SessionEvent::StreamDataBlocked { stream_id, .. } => {
                    self.streams
                        .flush_stream_credit(&mut self.session, stream_id)?;
                }
                SessionEvent::Ping { nonce, ack: false } => self.pong = Some(nonce),
                SessionEvent::GoAway { .. } => {
                    self.drain.get_or_insert_with(|| Drain {
                        deadline: Instant::now() + DRAIN_TIMEOUT,
                        close_code: ErrorCode::NONE,
                    });
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn datagram(&mut self, event: DatagramEvent) -> Result<(), SessionError> {
        match event {
            DatagramEvent::Received(record) => {
                if let Some(SessionEvent::Datagram { flow_id, payload }) =
                    self.session.receive_datagram(&record)?
                {
                    self.streams.datagram(flow_id, payload);
                }
                Ok(())
            }
            DatagramEvent::Queued { permit, datagram } => {
                datagram::send(&mut self.session, permit, &datagram)
            }
        }
    }

    fn go_away(&mut self) -> Result<(), SessionError> {
        self.session.goaway(ErrorCode::SHUTTING_DOWN, &[])?;
        self.drain = Some(Drain {
            deadline: Instant::now() + DRAIN_TIMEOUT,
            close_code: ErrorCode::SHUTTING_DOWN,
        });
        Ok(())
    }

    fn tick(&mut self) -> Result<Option<Ending>, SessionError> {
        let now = Instant::now();
        if let Some(drain) = self.drain
            && now >= drain.deadline
        {
            return Ok(Some(Ending::close(drain.close_code, Ok(()))));
        }
        if unix_time().map_or(true, |time| self.session.is_expired(time)) {
            return Ok(Some(Ending::close(
                ErrorCode::AUTHENTICATION_FAILED,
                Err(ServerError::TokenExpired),
            )));
        }
        if self.cover_interval_ms != 0 {
            let elapsed = u64::try_from((now - self.started).as_millis()).unwrap_or(u64::MAX);
            self.session
                .cover_traffic(elapsed, self.streams.is_empty())?;
        }
        Ok(None)
    }
}

async fn next_datagram(carrier: &mut Option<Carrier>) -> DatagramEvent {
    match carrier {
        Some(carrier) => carrier.event().await,
        None => future::pending().await,
    }
}
