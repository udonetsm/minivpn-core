//! Notify payload body, RFC 7296, section 3.10.

use crate::Error;

/// Payload type of Notify (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 41;

// Error types (RFC 7296, section 3.10.1).
pub const NO_PROPOSAL_CHOSEN: u16 = 14;
pub const INVALID_KE_PAYLOAD: u16 = 17;
pub const AUTHENTICATION_FAILED: u16 = 24;
pub const NO_ADDITIONAL_SAS: u16 = 35;
pub const INTERNAL_ADDRESS_FAILURE: u16 = 36;
pub const TS_UNACCEPTABLE: u16 = 38;

// Status types (RFC 7296, section 3.10.1).
pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
pub const COOKIE: u16 = 16390;
pub const REKEY_SA: u16 = 16393;
// Registered by RFC 4555.
pub const MOBIKE_SUPPORTED: u16 = 16396;
pub const UPDATE_SA_ADDRESSES: u16 = 16400;
// Registered by RFC 7427.
pub const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

/// First status type (RFC 7296, section 3.10.1).
const FIRST_STATUS: u16 = 16384;

/// Protocol ID, SPI Size and Notify Message Type (RFC 7296, section 3.10).
const FIXED_LEN: usize = 4;

/// Fields of a Notify body (RFC 7296, section 3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notify<'a> {
    /// Protocol ID; zero when there is no SPI (RFC 7296, section 3.10).
    pub protocol: u8,
    /// Notify Message Type (RFC 7296, section 3.10.1).
    pub kind: u16,
    /// SPI, may be empty (RFC 7296, section 3.10).
    pub spi: &'a [u8],
    /// Notification Data, may be empty (RFC 7296, section 3.10).
    pub data: &'a [u8],
}

impl<'a> Notify<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.10).
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < FIXED_LEN {
            return Err(Error::Malformed);
        }
        let end = FIXED_LEN + usize::from(body[1]);
        let spi = body.get(FIXED_LEN..end).ok_or(Error::Malformed)?;
        Ok(Notify {
            // Ignored on receipt without an SPI (RFC 7296, section 3.10).
            protocol: if spi.is_empty() { 0 } else { body[0] },
            kind: u16::from_be_bytes([body[2], body[3]]),
            spi,
            data: &body[end..],
        })
    }

    /// True for error types, false for status types
    /// (RFC 7296, section 3.10.1).
    pub fn is_error(&self) -> bool {
        self.kind < FIRST_STATUS
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.10). An SPI over 255 octets is `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let spi_len = u8::try_from(self.spi.len()).map_err(|_| Error::Malformed)?;
        let data_at = FIXED_LEN + self.spi.len();
        let len = data_at
            .checked_add(self.data.len())
            .ok_or(Error::BufferTooSmall)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        // Sent as zero without an SPI (RFC 7296, section 3.10).
        out[0] = if spi_len == 0 { 0 } else { self.protocol };
        out[1] = spi_len;
        out[2..FIXED_LEN].copy_from_slice(&self.kind.to_be_bytes());
        out[FIXED_LEN..data_at].copy_from_slice(self.spi);
        out[data_at..].copy_from_slice(self.data);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.10 & 3.10.1: Unit tests for private constants and internal behaviors in notify.rs

    #[test]
    fn rfc7296_sec3_10_1_private_first_status_constant() {
        // RFC 7296, Section 3.10.1: "Notify Message Types in the range 16384 to 65535 are Status Types"
        // FIRST_STATUS defines the lower bound for status types vs error types.
        assert_eq!(FIRST_STATUS, 16384);
    }

    #[test]
    fn rfc7296_sec3_10_private_fixed_len_constant() {
        // RFC 7296, Section 3.10: Fixed Notify header consists of Protocol ID (1), SPI Size (1), and Notify Message Type (2) = 4 octets
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_10_private_payload_constant() {
        // RFC 7296, Section 3.2: Notify payload type constant is 41
        assert_eq!(PAYLOAD, 41);
    }
}
