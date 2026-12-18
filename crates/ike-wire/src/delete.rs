//! Delete payload body, RFC 7296, section 3.11.

use crate::Error;

/// Payload type of Delete (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 42;

// Protocol IDs (RFC 7296, section 3.11).
pub const PROTOCOL_IKE: u8 = 1;
pub const PROTOCOL_AH: u8 = 2;
pub const PROTOCOL_ESP: u8 = 3;

/// Protocol ID, SPI Size and Num of SPIs (RFC 7296, section 3.11).
const FIXED_LEN: usize = 4;
/// Size of an AH or ESP SPI (RFC 7296, section 3.11).
const SPI_LEN: usize = 4;

/// Fields of a Delete body (RFC 7296, section 3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delete<'a> {
    /// The IKE SA of this message; its SPI is in the header, so none is
    /// listed (RFC 7296, section 3.11).
    Ike,
    /// Child SAs of one protocol (RFC 7296, section 3.11).
    Child {
        /// `PROTOCOL_AH` or `PROTOCOL_ESP` (RFC 7296, section 3.11).
        protocol: u8,
        /// Inbound SPIs of the sender (RFC 7296, section 1.4.1).
        spis: &'a [[u8; SPI_LEN]],
    },
}

impl<'a> Delete<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.11).
    /// An unknown protocol or inconsistent sizes are `Malformed`.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < FIXED_LEN {
            return Err(Error::Malformed);
        }
        let (fixed, rest) = body.split_at(FIXED_LEN);
        let size = usize::from(fixed[1]);
        let count = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
        match fixed[0] {
            PROTOCOL_IKE if size == 0 && count == 0 && rest.is_empty() => Ok(Delete::Ike),
            protocol @ (PROTOCOL_AH | PROTOCOL_ESP) if size == SPI_LEN => {
                let (spis, tail) = rest.as_chunks::<SPI_LEN>();
                if !tail.is_empty() || spis.len() != count || spis.is_empty() {
                    return Err(Error::Malformed);
                }
                Ok(Delete::Child { protocol, spis })
            }
            _ => Err(Error::Malformed),
        }
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.11). A protocol other than AH or ESP, no SPIs or
    /// more than 65535 of them in `Child` are `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let (protocol, size, spis): (u8, usize, &[[u8; SPI_LEN]]) = match *self {
            Delete::Ike => (PROTOCOL_IKE, 0, &[]),
            Delete::Child { protocol, spis } => {
                if !matches!(protocol, PROTOCOL_AH | PROTOCOL_ESP) || spis.is_empty() {
                    return Err(Error::Malformed);
                }
                (protocol, SPI_LEN, spis)
            }
        };
        let count = u16::try_from(spis.len()).map_err(|_| Error::Malformed)?;
        let len = FIXED_LEN + spis.len() * SPI_LEN;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[0] = protocol;
        out[1] = size as u8;
        out[2..FIXED_LEN].copy_from_slice(&count.to_be_bytes());
        out[FIXED_LEN..].copy_from_slice(spis.as_flattened());
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_11_private_payload_constant() {
        // RFC 7296, Section 3.2 & Section 3.11: Delete Payload type MUST be 42
        assert_eq!(PAYLOAD, 42);
    }

    #[test]
    fn rfc7296_sec3_11_private_protocol_constants() {
        // RFC 7296, Section 3.11: Protocol IDs for Delete Payload
        // IKE = 1, AH = 2, ESP = 3
        assert_eq!(PROTOCOL_IKE, 1);
        assert_eq!(PROTOCOL_AH, 2);
        assert_eq!(PROTOCOL_ESP, 3);
    }

    #[test]
    fn rfc7296_sec3_11_private_fixed_len_constant() {
        // RFC 7296, Section 3.11: Fixed header length (Protocol ID 1B + SPI Size 1B + Num of SPIs 2B) MUST be 4 octets
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_11_private_spi_len_constant() {
        // RFC 7296, Section 3.11: SPI size for AH and ESP MUST be 4 octets
        assert_eq!(SPI_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_11_unit_parse_ike() {
        // RFC 7296, Section 3.11: Parsing IKE Delete body (Protocol 1, SPI Size 0, Count 0)
        let body = [PROTOCOL_IKE, 0, 0, 0];
        let delete = Delete::parse(&body).expect("Valid IKE Delete body MUST be parsed successfully");
        assert_eq!(delete, Delete::Ike);
    }

    #[test]
    fn rfc7296_sec3_11_unit_parse_child_esp() {
        // RFC 7296, Section 3.11: Parsing ESP Child Delete body with 1 SPI
        let body = [PROTOCOL_ESP, 4, 0, 1, 0x11, 0x22, 0x33, 0x44];
        let delete = Delete::parse(&body).expect("Valid ESP Delete body MUST be parsed successfully");
        assert_eq!(
            delete,
            Delete::Child {
                protocol: PROTOCOL_ESP,
                spis: &[[0x11, 0x22, 0x33, 0x44]],
            }
        );
    }

    #[test]
    fn rfc7296_sec3_11_unit_parse_malformed_short_body() {
        // RFC 7296, Section 3.11: Body shorter than FIXED_LEN (4 octets) MUST return Error::Malformed
        let body = [PROTOCOL_IKE, 0, 0];
        let err = Delete::parse(&body).expect_err("Body shorter than FIXED_LEN MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_11_unit_write_ike() {
        // RFC 7296, Section 3.11: Writing IKE Delete payload
        let delete = Delete::Ike;
        let mut buf = [0u8; 4];
        let len = delete.write(&mut buf).expect("Writing IKE Delete payload MUST succeed");
        assert_eq!(len, 4);
        assert_eq!(buf, [PROTOCOL_IKE, 0, 0, 0]);
    }

    #[test]
    fn rfc7296_sec3_11_unit_write_buffer_too_small() {
        // RFC 7296, Section 3.11: Output buffer smaller than required MUST return Error::BufferTooSmall
        let delete = Delete::Ike;
        let mut buf = [0u8; 3];
        let err = delete.write(&mut buf).expect_err("Buffer too small MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }
}
