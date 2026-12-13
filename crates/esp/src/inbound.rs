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
    fn doit<'a>(&mut self, packet: &'a mut [u8]) -> Result<Option<Opened<'a>>, Error> {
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
