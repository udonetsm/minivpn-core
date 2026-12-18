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

    fn seal(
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTransform {
        iv: usize,
        block: usize,
        icv: usize,
    }

    impl Transform for TestTransform {
        fn iv_len(&self) -> usize {
            self.iv
        }
        fn icv_len(&self) -> usize {
            self.icv
        }
        fn block_len(&self) -> usize {
            self.block
        }
        fn seal(
            &mut self,
            _header: Header,
            _iv: &mut [u8],
            _data: &mut [u8],
            _icv: &mut [u8],
        ) -> Result<(), Error> {
            Ok(())
        }
        fn open(
            &mut self,
            _header: Header,
            _iv: &[u8],
            _data: &mut [u8],
            _icv: &[u8],
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    // RFC 4303, section 3.3: Verifies that lengths helper returns transform IV, block, and ICV lengths.
    #[test]
    fn rfc4303_3_3_unit_outbound_lengths_helper() {
        let transform = TestTransform {
            iv: 8,
            block: 16,
            icv: 12,
        };
        let outbound = Outbound::new(0x1234_5678, false, transform).unwrap();
        assert_eq!(outbound.lengths(), (8, 16, 12));
    }

    // RFC 4303, section 2.1: The SPI value of zero (0) is reserved for local,
    // implementation-specific use and MUST NOT be sent on the wire.
    #[test]
    fn rfc4303_2_1_unit_outbound_new_spi_zero_error() {
        let transform = TestTransform {
            iv: 0,
            block: 1,
            icv: 0,
        };
        assert_eq!(
            Outbound::new(0, false, transform).err(),
            Some(Error::Spi)
        );
    }

    // RFC 4303, section 2.1: Creating an Outbound SA with a valid non-zero SPI succeeds.
    #[test]
    fn rfc4303_2_1_unit_outbound_new_valid_spi() {
        let transform = TestTransform {
            iv: 0,
            block: 1,
            icv: 0,
        };
        assert!(Outbound::new(0x1234_5678, false, transform).is_ok());
    }
}
