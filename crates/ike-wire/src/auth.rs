//! Authentication payload body, RFC 7296, section 3.8. The data is neither
//! computed nor verified here.

use crate::Error;

/// Payload type of Authentication (RFC 7296, section 3.8).
pub const PAYLOAD: u8 = 39;

// Auth Methods (RFC 7296, section 3.8).
pub const RSA_SIGNATURE: u8 = 1;
pub const SHARED_KEY_MIC: u8 = 2;
// Registered by RFC 7427; its inner structure is part of `data`.
pub const DIGITAL_SIGNATURE: u8 = 14;

/// Auth Method and RESERVED (RFC 7296, section 3.8).
const FIXED_LEN: usize = 4;

/// Fields of an AUTH body (RFC 7296, section 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auth<'a> {
    /// Auth Method (RFC 7296, section 3.8).
    pub method: u8,
    /// Authentication Data (RFC 7296, section 2.15).
    pub data: &'a [u8],
}

impl<'a> Auth<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.8).
    /// Empty Authentication Data is `Malformed`.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() <= FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.8).
        Ok(Auth {
            method: body[0],
            data: &body[FIXED_LEN..],
        })
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.8).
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
        // RESERVED is sent as zero (RFC 7296, section 3.8).
        out[..FIXED_LEN].copy_from_slice(&[self.method, 0, 0, 0]);
        out[FIXED_LEN..].copy_from_slice(self.data);
        Ok(len)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_8_private_payload_constant() {
        // RFC 7296, Section 3.8: Authentication Payload type MUST be 39
        assert_eq!(PAYLOAD, 39);
    }

    #[test]
    fn rfc7296_sec3_8_private_fixed_len_constant() {
        // RFC 7296, Section 3.8: Fixed header size (Auth Method 1 byte + RESERVED 3 bytes) MUST be 4 octets
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_8_parse_valid_rsa() {
        // RFC 7296, Section 3.8: Parse valid AUTH body with RSA Digital Signature method (1)
        let mut body = [0u8; 4 + 6];
        body[0] = RSA_SIGNATURE; // Method 1
        body[1..4].copy_from_slice(&[0x00, 0x00, 0x00]); // RESERVED
        body[4..].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

        let auth = Auth::parse(&body).expect("Valid RSA AUTH body MUST be parsed successfully");
        assert_eq!(auth.method, RSA_SIGNATURE);
        assert_eq!(auth.data, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    }

    #[test]
    fn rfc7296_sec3_8_parse_reserved_field_ignored() {
        // RFC 7296, Section 3.8: "RESERVED (3 octets) - MUST be sent as zero; MUST be ignored on receipt."
        let mut body = [0u8; 8];
        body[0] = RSA_SIGNATURE;
        body[1..4].copy_from_slice(&[0xFF, 0xAA, 0x55]); // Non-zero RESERVED field
        body[4..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let auth = Auth::parse(&body).expect("Non-zero RESERVED field MUST be ignored on receipt");
        assert_eq!(auth.method, RSA_SIGNATURE);
        assert_eq!(auth.data, &[0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn rfc7296_sec3_8_parse_empty_body_rejection() {
        // RFC 7296, Section 3.8: Empty AUTH body is invalid
        let err = Auth::parse(&[]).expect_err("Empty AUTH body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_8_parse_truncated_1_byte() {
        // RFC 7296, Section 3.8: 1-byte body shorter than fixed header MUST be rejected
        let err = Auth::parse(&[0x01]).expect_err("1-byte AUTH body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_8_parse_truncated_3_bytes() {
        // RFC 7296, Section 3.8: 3-byte body MUST be rejected
        let err = Auth::parse(&[0x01, 0x00, 0x00]).expect_err("3-byte AUTH body MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_8_parse_fixed_header_only_no_data() {
        // RFC 7296, Section 3.8: Body with only 4 octets header and 0 octets data MUST be rejected
        let body = [0x01, 0x00, 0x00, 0x00];
        let err = Auth::parse(&body).expect_err("4-byte AUTH body without Authentication Data MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_8_write_valid_payload() {
        // RFC 7296, Section 3.8: Serialization of valid AUTH payload
        let auth_data = [0x11, 0x22, 0x33, 0x44];
        let auth = Auth {
            method: RSA_SIGNATURE,
            data: &auth_data,
        };

        let mut buf = [0u8; 16];
        let len = auth.write(&mut buf).expect("Writing valid AUTH payload MUST succeed");

        assert_eq!(len, 8);
        assert_eq!(buf[0], RSA_SIGNATURE);
        assert_eq!(&buf[1..4], &[0x00, 0x00, 0x00]); // RESERVED MUST be zero
        assert_eq!(&buf[4..8], &auth_data);
    }

    #[test]
    fn rfc7296_sec3_8_write_must_clear_reserved() {
        // RFC 7296, Section 3.8: "RESERVED (3 octets) - MUST be sent as zero"
        let auth_data = [0x55, 0x66];
        let auth = Auth {
            method: SHARED_KEY_MIC,
            data: &auth_data,
        };

        let mut buf = [0xFFu8; 8];
        let len = auth.write(&mut buf).expect("Writing AUTH payload MUST succeed");

        assert_eq!(len, 6);
        assert_eq!(&buf[1..4], &[0x00, 0x00, 0x00], "RESERVED field MUST be zeroed out on write");
    }

    #[test]
    fn rfc7296_sec3_8_write_empty_data_rejection() {
        // RFC 7296, Section 3.8: Empty Authentication Data is invalid and MUST NOT be written
        let auth = Auth {
            method: RSA_SIGNATURE,
            data: &[],
        };

        let mut buf = [0u8; 8];
        let err = auth.write(&mut buf).expect_err("Writing AUTH payload with empty data MUST fail");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_8_write_buffer_too_small() {
        // RFC 7296, Section 3.8: Buffer smaller than 4 + data.len() MUST return BufferTooSmall
        let auth_data = [0x01, 0x02, 0x03, 0x04];
        let auth = Auth {
            method: RSA_SIGNATURE,
            data: &auth_data,
        };

        let mut buf = [0u8; 7]; // Buffer size 7, required 8
        let err = auth.write(&mut buf).expect_err("Buffer too small MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }
}
