//! IP Encapsulating Security Payload, RFC 4303.
//!
//! This crate depends on no other crate of the project and exposes only
//! primitive types, slices and its own types.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "aes-gcm")]
mod builtin;
#[cfg(feature = "aes-cbc")]
mod cbc;
#[cfg(feature = "aes-gcm")]
mod gcm;
mod inbound;
mod outbound;
mod packet;
mod replay;
mod seq;
mod tunnel;

#[cfg(feature = "aes-gcm")]
pub use builtin::{Builtin, KEYMAT_LEN};
pub use inbound::Inbound;
pub use outbound::Outbound;

/// Errors of ESP processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Packet is too short or badly aligned (RFC 4303, section 2).
    Malformed,
    /// Output buffer cannot hold the result.
    BufferTooSmall,
    /// Sequence number would cycle (RFC 4303, section 3.3.3).
    SequenceOverflow,
    /// Duplicate or left of the window (RFC 4303, section 3.4.3).
    Replay,
    /// Integrity check failed (RFC 4303, section 3.4.4).
    Integrity,
    /// Invalid padding (RFC 4303, section 2.4).
    Padding,
    /// SPI is reserved or belongs to another SA (RFC 4303, section 2.1).
    Spi,
    /// Algorithm or key size is not built in (RFC 7296, section 3.3.2).
    Unsupported,
    /// Keying material has a wrong length (RFC 4106, section 8.1).
    KeyLength,
    /// The system random source failed (RFC 3602, section 3).
    Random,
}

/// Values a transform must authenticate (RFC 4303, section 3.3.2.2).
#[derive(Debug, Clone, Copy)]
pub struct Header {
    /// Security Parameters Index (RFC 4303, section 2.1).
    pub spi: u32,
    /// Full sequence number (RFC 4303, section 2.2).
    pub seq: u64,
    /// Extended Sequence Number in use (RFC 4303, section 2.2.1).
    pub esn: bool,
}

/// Combined mode algorithm (RFC 4303, section 3.2.3).
///
/// Required by ESP from below; built in or provided by the user of the crate.
pub trait Transform {
    /// Length of the explicit IV (RFC 4303, section 2.3).
    fn iv_len(&self) -> usize;
    /// Length of the ICV (RFC 4303, section 2.8).
    fn icv_len(&self) -> usize;
    /// Padding modulus (RFC 4303, section 2.4).
    fn block_len(&self) -> usize;

    /// Writes `iv`, encrypts `data` in place and writes `icv`
    /// (RFC 4303, section 3.3.2.2).
    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error>;

    /// Verifies `icv` and decrypts `data` in place
    /// (RFC 4303, section 3.4.4.2).
    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error>;
}

/// Outbound contract (RFC 4303, section 3.3).
pub trait Seal {
    /// Returns the packet length for a payload of `payload_len` octets,
    /// so the caller can size the buffer (RFC 4303, section 2).
    fn packet_len(&self, payload_len: usize) -> Result<usize, Error>;

    /// Builds an ESP packet in `packet` and returns its length.
    fn seal(
        &mut self,
        next_header: u8,
        payload: &[u8],
        packet: &mut [u8],
    ) -> Result<usize, Error>;
}

/// Decrypted content of an accepted packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened<'a> {
    /// Next Header value (RFC 4303, section 2.6).
    pub next_header: u8,
    /// Payload Data without IV and ESP trailer (RFC 4303, section 2.3).
    pub payload: &'a [u8],
}

/// Inbound contract (RFC 4303, section 3.4).
pub trait Open {
    /// Verifies and decrypts `packet` in place.
    /// `None` means a dummy packet (RFC 4303, section 2.6).
    fn open<'a>(&mut self, packet: &'a mut [u8]) -> Result<Option<Opened<'a>>, Error>;
}

/// Reads the Sequence Number field for an audit log entry
/// (RFC 4303, section 4). `Inbound` leaves the header intact on errors.
pub fn sequence(packet: &[u8]) -> Option<u32> {
    match packet {
        [_, _, _, _, a, b, c, d, ..] => Some(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}

/// Reads the SPI so the caller can select an SA (RFC 4303, section 2.1).
/// Returns `None` for short packets and for the reserved value zero.
pub fn spi(packet: &[u8]) -> Option<u32> {
    match packet {
        [a, b, c, d, ..] => Some(u32::from_be_bytes([*a, *b, *c, *d])).filter(|&v| v != 0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4303, section 2.1: SPI is 32-bit at bytes 0..4, network byte order.
    #[test]
    fn rfc4303_2_1_spi_unit_reads_big_endian_nonzero() {
        let packet = [0xde, 0xad, 0xbe, 0xef];
        assert_eq!(spi(&packet), Some(0xdead_beef));
    }

    // RFC 4303, section 2.1: SPI value zero MUST NOT be sent on the wire.
    #[test]
    fn rfc4303_2_1_spi_unit_rejects_reserved_zero() {
        assert_eq!(spi(&[0, 0, 0, 0]), None);
    }

    // RFC 4303, section 2: packet begins with two 4-byte fields.
    #[test]
    fn rfc4303_2_1_spi_unit_rejects_short_packet() {
        assert_eq!(spi(&[0xde, 0xad, 0xbe]), None);
    }

    // RFC 4303, section 2.2 and Figure 1: Sequence Number is 32-bit at
    // bytes 4..8, network byte order.
    #[test]
    fn rfc4303_2_2_seq_unit_reads_big_endian() {
        let packet = [0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd];
        assert_eq!(sequence(&packet), Some(0xaabb_ccdd));
    }

    // RFC 4303, section 2: packet begins with two 4-byte fields.
    #[test]
    fn rfc4303_2_2_seq_unit_rejects_short_packet() {
        assert_eq!(sequence(&[0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc]), None);
    }
}
