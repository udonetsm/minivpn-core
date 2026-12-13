//! Outbound packet processing (RFC 4303, section 3.3).

use crate::{packet, seq::Counter, Error, Header, Seal, Transform};

/// Sending side of one SA.
pub struct Outbound<T> {
    spi: u32,
    esn: bool,
    counter: Counter,
    transform: T,
}

impl<T: Transform> Outbound<T> {
    /// Creates the state of a new SA. SPI zero is reserved
    /// (RFC 4303, section 2.1).
    pub fn new(spi: u32, esn: bool, transform: T) -> Result<Self, Error> {
        if spi == 0 {
            return Err(Error::Spi);
        }
        Ok(Self {
            spi,
            esn,
            counter: Counter::new(esn),
            transform,
        })
    }

    /// IV, block and ICV lengths of the transform.
    fn lengths(&self) -> (usize, usize, usize) {
        (
            self.transform.iv_len(),
            self.transform.block_len(),
            self.transform.icv_len(),
        )
    }
}

impl<T: Transform> Seal for Outbound<T> {
    fn packet_len(&self, payload_len: usize) -> Result<usize, Error> {
        Ok(packet::layout(payload_len, self.lengths())?.total)
    }

    fn doit(
        &mut self,
        next_header: u8,
        payload: &[u8],
        packet: &mut [u8],
    ) -> Result<usize, Error> {
        // A number is consumed even if a later step fails, so it is never
        // used twice (RFC 4303, section 3.3.3).
        let seq = self.counter.next()?;
        let lengths = self.lengths();
        let (len, parts) =
            packet::build(self.spi, seq, lengths, next_header, payload, packet)?;
        let header = Header {
            spi: self.spi,
            seq,
            esn: self.esn,
        };
        // Encrypt and compute the ICV (RFC 4303, section 3.3.2.2).
        if let Err(error) = self.transform.seal(header, parts.iv, parts.data, parts.icv) {
            // Do not leave plaintext in the output buffer.
            packet[..len].fill(0);
            return Err(error);
        }
        Ok(len)
    }
}
