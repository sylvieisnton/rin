use crate::carrier::Carrier;

use super::{Session, SessionError, SessionEvent};

#[derive(Debug)]
pub enum TransportError<E> {
    UnreliableCarrier,
    Session(SessionError),
    Carrier(E),
}

impl<E> From<SessionError> for TransportError<E> {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl Session {
    pub fn transmit_over<C: Carrier>(
        &mut self,
        carrier: &mut C,
    ) -> Result<(), TransportError<C::Error>> {
        if !carrier.class().is_reliable() {
            return Err(TransportError::UnreliableCarrier);
        }
        while carrier.can_send() {
            let Some(record) = self.poll_transmit()? else {
                break;
            };
            carrier
                .send_record(record)
                .map_err(TransportError::Carrier)?;
        }
        Ok(())
    }

    pub fn receive_over<C: Carrier>(
        &mut self,
        carrier: &mut C,
    ) -> Result<Vec<SessionEvent>, TransportError<C::Error>> {
        if !carrier.class().is_reliable() {
            return Err(TransportError::UnreliableCarrier);
        }
        let mut events = Vec::new();
        while !self.is_closed() {
            let Some(record) = carrier.receive_record().map_err(TransportError::Carrier)? else {
                break;
            };
            events.extend(self.receive(&record)?);
        }
        Ok(events)
    }
}
