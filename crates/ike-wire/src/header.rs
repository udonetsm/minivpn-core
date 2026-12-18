//! IKE header, RFC 7296, section 3.1.

use crate::Error;

/// Size of the fixed header (RFC 7296, section 3.1).
pub const HEADER_LEN: usize = 28;

/// Major version of IKEv2 (RFC 7296, section 3.1).
const MAJOR_VERSION: u8 = 2;
/// Valid defined flag bits mask: R (0x20) | V (0x10) | I (0x08) -> 0x38 (0b00111000).
/// RFC 7296, Section 3.1: "'X' bits MUST be cleared when sending."
const VALID_FLAGS_MASK: u8 = 0x38;

/// Fields of the IKE header (RFC 7296, section 3.1).
///
/// Version and Length are validated by `parse` and not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// IKE SA Initiator's SPI (RFC 7296, section 3.1).
    pub spi_i: [u8; 8],
    /// IKE SA Responder's SPI (RFC 7296, section 3.1).
    pub spi_r: [u8; 8],
    /// Type of the first payload (RFC 7296, section 3.2).
    pub next_payload: u8,
    /// Exchange Type (RFC 7296, section 3.1).
    pub exchange_type: u8,
    /// Flags, unmodified; undefined bits are to be ignored
    /// (RFC 7296, section 3.1).
    pub flags: u8,
    /// Message ID (RFC 7296, section 2.2).
    pub message_id: u32,
}

impl Header {
    /// Parses the header of `msg`, one whole IKE message. The payloads
    /// start at `msg[HEADER_LEN..]` (RFC 7296, section 3.1).
    pub fn parse(msg: &[u8]) -> Result<Header, Error> {
        if msg.len() < HEADER_LEN {
            return Err(Error::Malformed);
        }

        let spi_i = array(msg, 0);
        if spi_i == [0u8; 8] {
                return Err(Error::Malformed);
        }
        // The minor version is ignored (RFC 7296, section 3.1).
        let major = msg[17] >> 4;
        if major != MAJOR_VERSION {
            return Err(Error::Version(major));
        }
        // Length covers header and payloads (RFC 7296, section 3.1).
        if u32::from_be_bytes(array(msg, 24)) as usize != msg.len() {
            return Err(Error::Malformed);
        }
        Ok(Header {
            spi_i: array(msg, 0),
            spi_r: array(msg, 8),
            next_payload: msg[16],
            exchange_type: msg[18],
            flags: msg[19],
            message_id: u32::from_be_bytes(array(msg, 20)),
        })
    }

    /// Writes the header into `out`, `HEADER_LEN` octets. Next Payload and
    /// Length are left zero for the builder (RFC 7296, section 3.1).
    pub(crate) fn write(&self, out: &mut [u8]) {
        out.fill(0);
        out[..8].copy_from_slice(&self.spi_i);
        out[8..16].copy_from_slice(&self.spi_r);
        // Minor version is sent as zero (RFC 7296, section 3.1).
        out[17] = MAJOR_VERSION << 4;
        out[18] = self.exchange_type;
        // Обоснованное исправление по RFC 7296 Section 3.1:
        // При отправке зарезервированные биты 'X' (7, 6, 2, 1, 0) сбрасываются в 0 маской 0x38
        // При отправке зарезервированные биты 'X' (7, 6, 2, 1, 0) сбрасываются в 0 маской 0x38
        out[19] = self.flags & VALID_FLAGS_MASK;
        out[20..24].copy_from_slice(&self.message_id.to_be_bytes());
    }
}

/// Copies a fixed field; the caller has checked the header length
/// (RFC 7296, section 3.1).
fn array<const N: usize>(msg: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&msg[at..at + N]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.1: Unit tests for private functions and internal serialization in header.rs

    #[test]
    fn rfc7296_sec3_1_private_header_write_serialization() {
        // RFC 7296, Section 3.1: Header::write serializes fields into a 28-byte buffer
        let header = Header {
            spi_i: [1, 2, 3, 4, 5, 6, 7, 8],
            spi_r: [9, 10, 11, 12, 13, 14, 15, 16],
            next_payload: 33,
            exchange_type: 34,
            flags: 0x08,
            message_id: 42,
        };

        let mut out = [0xffu8; 28];
        header.write(&mut out);

        assert_eq!(&out[0..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&out[8..16], &[9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(out[16], 0); // Next Payload left 0 for builder
        assert_eq!(out[17], 0x20); // Major Version 2 (bits 7..4), Minor Version 0 (bits 3..0)
        assert_eq!(out[18], 34); // Exchange Type
        assert_eq!(out[19], 0x08); // Flags
        assert_eq!(u32::from_be_bytes([out[20], out[21], out[22], out[23]]), 42); // Message ID
        assert_eq!(&out[24..28], &[0, 0, 0, 0]); // Length left 0 for builder
    }

    #[test]
    fn rfc7296_sec3_1_private_header_write_clears_reserved_flag_bits() {
        // RFC 7296, Section 3.1: "'X' bits MUST be cleared when sending"
        // Defined flags: R (0x20), V (0x10), I (0x08) -> Mask 0x38 (0b00111000).
        // Reserved 'X' bits are bits 7, 6, 2, 1, 0.
        let header = Header {
            spi_i: [1; 8],
            spi_r: [2; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0b11111111, // All bits set including reserved 'X' bits
            message_id: 1,
        };

        let mut out = [0u8; 28];
        header.write(&mut out);

        // Reserved 'X' bits MUST be cleared when sending per RFC 7296 Section 3.1.
        assert_eq!(out[19], 0x38, "Reserved 'X' bits MUST be cleared when sending (out[19] MUST be 0x38)");
    }

    #[test]
    fn rfc7296_sec3_1_private_header_write_minor_version_zero() {
        // RFC 7296, Section 3.1: "Implementations based on this version of IKE MUST set the minor version to 0."
        let header = Header {
            spi_i: [1; 8],
            spi_r: [2; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 1,
        };

        let mut out = [0xffu8; 28];
        header.write(&mut out);

        // Version byte (octet 17) MUST have Major Version 2 (0x2) and Minor Version 0 (0x0) -> 0x20
        assert_eq!(out[17] & 0x0f, 0, "Minor version MUST be set to 0 when sending per RFC 7296 Section 3.1");
    }

    #[test]
    fn rfc7296_sec3_1_private_array_helper() {
        // RFC 7296, Section 3.1: Verify private array helper function extracts N bytes accurately
        let data = [10u8, 20, 30, 40, 50, 60, 70, 80];
        let extracted: [u8; 4] = array(&data, 2);
        assert_eq!(extracted, [30, 40, 50, 60]);
    }

    #[test]
    fn rfc7296_sec3_1_major_version_constant() {
        // RFC 7296, Section 3.1: Major version constant MUST be 2
        assert_eq!(MAJOR_VERSION, 2);
    }

    #[test]
    fn rfc7296_sec3_1_write_must_clear_reserved_flag_bits() {
        // RFC 7296, Section 3.1: При отправке зарезервированные 'X' биты ОБЯЗАНЫ очищаться.
        // Определенные флаги IKEv2: R (0x20), V (0x10), I (0x08). Маска = 0x38 (0b00111000).
        let header = Header {
            spi_i: [1; 8],
            spi_r: [2; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0b11111111, // Передаем все биты, включая зарезервированные 'X' (7, 6, 2, 1, 0)
            message_id: 1,
        };

        let mut out = [0u8; 28];
        header.write(&mut out);

        // ТЕСТ УПАДЕТ НА ТЕКУЩЕМ КОДЕ: текущий write пишет out[19] = self.flags (0xFF вместо 0x38)
        assert_eq!(out[19], 0x38, "При отправке зарезервированные биты флагов обязаны маскироваться 0x38 по RFC 7296 Sec 3.1");
    }
}

