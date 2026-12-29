use crate::record::RecordType;
use crate::secure::{OpenJob, OpenedBuffer, SealJob, SecureError};

use super::{Session, SessionError, SessionEvent, SessionState};

pub enum Transmit {
    Ready(Vec<u8>),
    Seal(SealJob),
}

impl Transmit {
    pub fn ty(&self) -> Option<RecordType> {
        match self {
            Self::Ready(record) => record.first().copied().map(RecordType::from_u8),
            Self::Seal(job) => Some(job.ty()),
        }
    }

    pub fn into_record(self) -> Result<Vec<u8>, SecureError> {
        match self {
            Self::Ready(record) => Ok(record),
            Self::Seal(job) => job.seal(),
        }
    }
}

pub struct ReceiveJob {
    ticket: u64,
    job: OpenJob,
}

impl ReceiveJob {
    pub fn open(self) -> Result<ReceivedRecord, SecureError> {
        Ok(ReceivedRecord {
            ticket: self.ticket,
            opened: self.job.open()?,
        })
    }
}

pub struct ReceivedRecord {
    ticket: u64,
    opened: OpenedBuffer,
}

impl Session {
    pub fn prepare_receive(&mut self, record: Vec<u8>) -> Result<ReceiveJob, SessionError> {
        if !self.is_established() {
            return Err(SessionError::WrongState { state: self.state });
        }
        let job = self
            .recv_cipher
            .as_mut()
            .ok_or(SessionError::WrongState { state: self.state })?
            .prepare_open(record)?;
        let ticket = self.prepared;
        self.prepared += 1;
        Ok(ReceiveJob { ticket, job })
    }

    pub fn receive_opened(
        &mut self,
        record: ReceivedRecord,
    ) -> Result<Vec<SessionEvent>, SessionError> {
        if record.ticket != self.applied {
            return Err(SessionError::OutOfOrder);
        }
        self.applied += 1;
        let mut events = Vec::new();
        if self.state == SessionState::Closed || self.state == SessionState::Closing {
            return Ok(events);
        }
        match record.opened.key_update() {
            Some(generation) => self.receive_key_update(generation, &mut events)?,
            None => self.receive_application(
                record.opened.ty(),
                record.opened.plaintext(),
                &mut events,
            )?,
        }
        self.note_receive();
        Ok(events)
    }
}
