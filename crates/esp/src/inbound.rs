//! Inbound packet processing (RFC 4303, section 3.4).

use crate::{packet, replay::Window, Error, Header, Open, Opened, Transform};

/// Next Header value of a dummy packet (RFC 4303, section 2.6).
const NO_NEXT_HEADER: u8 = 59;

/// Receiving side of one SA.
pub struct Inbound<T> {
    spi: u32,
    esn: bool,
    window: Window,
    transform: T,
}

impl<T: Transform> Inbound<T> {
    /// Creates the state of a new SA. SPI zero is reserved
    /// (RFC 4303, section 2.1).
    pub fn new(spi: u32, esn: bool, transform: T) -> Result<Self, Error> {
        if spi == 0 {
            return Err(Error::Spi);
        }
        Ok(Self {
            spi,
            esn,
            window: Window::new(esn),
            transform,
        })
    }

    /// Turns anti-replay off; it is on by default
    /// (RFC 4303, section 3.4.3).
    pub fn without_anti_replay(mut self) -> Self {
        self.window.disable();
        self
    }
}

impl<T: Transform> Open for Inbound<T> {
    fn open<'a>(&mut self, packet: &'a mut [u8]) -> Result<Option<Opened<'a>>, Error> {
        let spi = crate::spi(packet);
        let (low, parts) = packet::parse(
            packet,
            self.transform.iv_len(),
            self.transform.icv_len(),
        )?;
        // The caller selects the SA by SPI (RFC 4303, section 3.4.2).
        if spi != Some(self.spi) {
            return Err(Error::Spi);
        }
        // Reject replays before decryption (RFC 4303, section 3.4.3).
        let seq = self.window.check(low)?;
        let header = Header {
            spi: self.spi,
            seq,
            esn: self.esn,
        };
        // Verify and decrypt (RFC 4303, section 3.4.4.2).
        if let Err(error) = self.transform.open(header, parts.iv, parts.data, parts.icv) {
            // Never expose unauthenticated plaintext.
            parts.data.fill(0);
            return Err(error);
        }
        // Only authenticated packets move the window (RFC 4303, section 3.4.3).
        self.window.update(seq);

        let (next_header, payload) = packet::unpad(parts.data)?;
        // Dummy packets are discarded (RFC 4303, section 2.6).
        if next_header == NO_NEXT_HEADER {
            return Ok(None);
        }
        Ok(Some(Opened {
            next_header,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyTransform;

    impl Transform for DummyTransform {
        fn iv_len(&self) -> usize {
            0
        }
        fn icv_len(&self) -> usize {
            0
        }
        fn block_len(&self) -> usize {
            1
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

    // RFC 4303, section 2.6: The protocol value 59 (which means "no next header")
    // MUST be used to designate a "dummy" packet.
    #[test]
    fn rfc4303_2_6_unit_no_next_header_constant() {
        assert_eq!(NO_NEXT_HEADER, 59);
    }

    // RFC 4303, section 2.1: The SPI value of zero (0) is reserved for local,
    // implementation-specific use and MUST NOT be sent on the wire.
    #[test]
    fn rfc4303_2_1_unit_inbound_new_spi_zero_error() {
        assert_eq!(Inbound::new(0, false, DummyTransform).err(), Some(Error::Spi));
    }

    // RFC 4303, section 2.1: Creating an Inbound SA with a valid non-zero SPI succeeds.
    #[test]
    fn rfc4303_2_1_unit_inbound_new_valid_spi() {
        assert!(Inbound::new(0x1234_5678, false, DummyTransform).is_ok());
    }

    // RFC 4303, section 3.4.3: Anti-replay service processing can be disabled via without_anti_replay.
    #[test]
    fn rfc4303_3_4_3_unit_without_anti_replay_builder() {
        let inbound = Inbound::new(0x1234_5678, false, DummyTransform)
            .unwrap()
            .without_anti_replay();
        assert_eq!(inbound.spi, 0x1234_5678);
    }
}
