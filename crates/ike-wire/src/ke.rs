//! Key Exchange payload body, RFC 7296, section 3.4.

use crate::Error;

/// Payload type of Key Exchange (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 34;

/// Group number and RESERVED (RFC 7296, section 3.4).
const FIXED_LEN: usize = 4;

/// Fields of a KE body (RFC 7296, section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ke<'a> {
    /// Diffie-Hellman Group Num (RFC 7296, section 3.4).
    pub group: u16,
    /// Key Exchange Data. Its length depends on the group and is checked by
    /// the caller (RFC 7296, section 3.4).
    pub data: &'a [u8],
}

impl<'a> Ke<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.4).
    /// Empty Key Exchange Data is `Malformed`.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() <= FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.4).
        Ok(Ke {
            group: u16::from_be_bytes([body[0], body[1]]),
            data: &body[FIXED_LEN..],
        })
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.4).
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.data.is_empty() {
            return Err(Error::Malformed);
        }
        let len = self
            .data
            .len()
            .checked_add(FIXED_LEN)
            .ok_or(Error::BufferTooSmall)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[..2].copy_from_slice(&self.group.to_be_bytes());
        out[2..FIXED_LEN].fill(0);
        out[FIXED_LEN..].copy_from_slice(self.data);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_2_private_payload_constant() {
        // RFC 7296, Section 3.2: Key Exchange Payload type MUST be 34
        assert_eq!(PAYLOAD, 34);
    }

    #[test]
    fn rfc7296_sec3_4_private_fixed_len_constant() {
        // RFC 7296, Section 3.4: Fixed header size (Group Num 2 bytes + RESERVED 2 bytes) MUST be 4 octets
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_4_parse_valid_modp2048() {
        // RFC 7296, Section 3.4: Parse valid KE body for DH Group 14 (MODP 2048)
        let mut body = [0u8; 4 + 256];
        body[0..2].copy_from_slice(&14u16.to_be_bytes()); // Group 14
        body[2..4].copy_from_slice(&[0x00, 0x00]); // RESERVED
        body[4..].fill(0xAA); // 256 bytes key exchange data

        let ke = Ke::parse(&body).expect("Valid MODP2048 KE body MUST be parsed successfully");
        assert_eq!(ke.group, 14);
        assert_eq!(ke.data.len(), 256);
        assert_eq!(ke.data[0], 0xAA);
    }

    #[test]
    fn rfc7296_sec3_4_parse_valid_ecp256() {
        // RFC 7296, Section 3.4: Parse valid KE body for DH Group 19 (256-bit Random ECP)
        let mut body = [0u8; 4 + 64];
        body[0..2].copy_from_slice(&19u16.to_be_bytes()); // Group 19
        body[2..4].copy_from_slice(&[0x00, 0x00]); // RESERVED
        body[4..].fill(0xBB); // 64 bytes key exchange data

        let ke = Ke::parse(&body).expect("Valid ECP256 KE body MUST be parsed successfully");
        assert_eq!(ke.group, 19);
        assert_eq!(ke.data.len(), 64);
        assert_eq!(ke.data[0], 0xBB);
    }

    #[test]
    fn rfc7296_sec3_4_parse_reserved_field_ignored() {
        // RFC 7296, Section 3.4: "RESERVED (2 octets) - MUST be sent as zero; MUST be ignored on receipt."
        let mut body = [0u8; 8];
        body[0..2].copy_from_slice(&14u16.to_be_bytes());
        body[2..4].copy_from_slice(&[0xFF, 0xFF]); // Non-zero RESERVED field
        body[4..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let ke = Ke::parse(&body).expect("Non-zero RESERVED field MUST be ignored on receipt");
        assert_eq!(ke.group, 14);
        assert_eq!(ke.data, &[0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn rfc7296_sec3_4_parse_empty_body_rejection() {
        // RFC 7296, Section 3.4: Empty KE body is invalid
        let err = Ke::parse(&[]).expect_err("Empty KE body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_parse_truncated_1_byte() {
        // RFC 7296, Section 3.4: 1-byte body shorter than fixed header MUST be rejected
        let err = Ke::parse(&[0x00]).expect_err("1-byte KE body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_parse_truncated_2_bytes() {
        // RFC 7296, Section 3.4: 2-byte body (group only) MUST be rejected
        let err = Ke::parse(&[0x00, 0x0E]).expect_err("2-byte KE body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_parse_truncated_3_bytes() {
        // RFC 7296, Section 3.4: 3-byte body MUST be rejected
        let err = Ke::parse(&[0x00, 0x0E, 0x00]).expect_err("3-byte KE body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_parse_fixed_header_only_no_data() {
        // RFC 7296, Section 3.4: "The length of the Key Exchange Data MUST be the length of the public value for the specified Diffie-Hellman group."
        // A 4-byte body containing 0 bytes of Key Exchange Data MUST be rejected.
        let body = [0x00, 0x0E, 0x00, 0x00];
        let err = Ke::parse(&body).expect_err("4-byte KE body without Key Exchange Data MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_write_valid_payload() {
        // RFC 7296, Section 3.4: Serialization of valid KE payload
        let dh_data = [0x11, 0x22, 0x33, 0x44];
        let ke = Ke {
            group: 14,
            data: &dh_data,
        };

        let mut buf = [0u8; 16];
        let len = ke.write(&mut buf).expect("Writing valid KE payload MUST succeed");

        assert_eq!(len, 8);
        assert_eq!(&buf[0..2], &14u16.to_be_bytes()); // Group Num in big endian
        assert_eq!(&buf[2..4], &[0x00, 0x00]); // RESERVED MUST be zero
        assert_eq!(&buf[4..8], &dh_data); // Key Exchange Data
    }

    #[test]
    fn rfc7296_sec3_4_write_must_clear_reserved() {
        // RFC 7296, Section 3.4: "RESERVED (2 octets) - MUST be sent as zero"
        // Ensure write clears RESERVED field even if output buffer contains dirty data.
        let dh_data = [0x55, 0x66];
        let ke = Ke {
            group: 19,
            data: &dh_data,
        };

        let mut buf = [0xFFu8; 8];
        let len = ke.write(&mut buf).expect("Writing KE payload MUST succeed");

        assert_eq!(len, 6);
        assert_eq!(&buf[2..4], &[0x00, 0x00], "RESERVED field MUST be zeroed out on write");
    }

    #[test]
    fn rfc7296_sec3_4_write_empty_data_rejection() {
        // RFC 7296, Section 3.4: Empty Key Exchange Data is invalid and MUST NOT be written.
        let ke = Ke {
            group: 14,
            data: &[],
        };

        let mut buf = [0u8; 8];
        let err = ke.write(&mut buf).expect_err("Writing KE payload with empty data MUST fail");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_4_write_buffer_too_small() {
        // RFC 7296, Section 3.4: Buffer smaller than 4 + data.len() MUST return BufferTooSmall
        let dh_data = [0x01, 0x02, 0x03, 0x04];
        let ke = Ke {
            group: 14,
            data: &dh_data,
        };

        let mut buf = [0u8; 7]; // Buffer size 7, required 8
        let err = ke.write(&mut buf).expect_err("Buffer too small MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_4_write_buffer_exact_fixed_len() {
        // RFC 7296, Section 3.4: Buffer of size 4 when data is non-empty MUST return BufferTooSmall
        let dh_data = [0x01, 0x02];
        let ke = Ke {
            group: 14,
            data: &dh_data,
        };

        let mut buf = [0u8; 4]; // Buffer size 4, required 6
        let err = ke.write(&mut buf).expect_err("Buffer size 4 MUST return Error::BufferTooSmall when data exists");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_4_write_parse_roundtrip() {
        // RFC 7296, Section 3.4: Roundtrip serialization and parsing
        let orig_data = [0x99, 0x88, 0x77, 0x66];
        let orig_ke = Ke {
            group: 14,
            data: &orig_data,
        };

        let mut buf = [0u8; 16];
        let len = orig_ke.write(&mut buf).expect("Write MUST succeed");

        let parsed_ke = Ke::parse(&buf[..len]).expect("Parse MUST succeed");
        assert_eq!(parsed_ke.group, orig_ke.group);
        assert_eq!(parsed_ke.data, orig_ke.data);
    }
}