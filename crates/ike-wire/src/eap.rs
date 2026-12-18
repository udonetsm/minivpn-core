//! EAP payload body, RFC 7296, section 3.16. The body is one EAP message;
//! EAP methods are not interpreted here.

use crate::Error;

/// Payload type of EAP (RFC 7296, section 3.16).
pub const PAYLOAD: u8 = 48;

// Codes (RFC 7296, section 3.16).
pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

/// Identity type (RFC 7296, section 3.16).
pub const TYPE_IDENTITY: u8 = 1;

/// Code, Identifier and Length (RFC 7296, section 3.16).
const HEAD_LEN: usize = 4;

/// Fields of an EAP message (RFC 7296, section 3.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eap<'a> {
    /// Code (RFC 7296, section 3.16).
    pub code: u8,
    /// Identifier; a response repeats the one of its request, which is up to
    /// the caller (RFC 7296, section 3.16).
    pub identifier: u8,
    /// Type, present only in a Request or Response (RFC 7296, section 3.16).
    pub kind: Option<u8>,
    /// Type_Data, empty without a Type (RFC 7296, section 3.16).
    pub data: &'a [u8],
}

impl<'a> Eap<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.16).
    ///
    /// `Malformed`: Length differs from the body size, unknown Code, a
    /// Request or Response without Type, or a longer Success or Failure.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < HEAD_LEN
            || usize::from(u16::from_be_bytes([body[2], body[3]])) != body.len()
        {
            return Err(Error::Malformed);
        }
        let (kind, data) = match (body[0], &body[HEAD_LEN..]) {
            (REQUEST | RESPONSE, [kind, data @ ..]) => (Some(*kind), data),
            (SUCCESS | FAILURE, rest @ []) => (None, rest),
            _ => return Err(Error::Malformed),
        };
        Ok(Eap {
            code: body[0],
            identifier: body[1],
            kind,
            data,
        })
    }

    /// Writes the message into `out` and returns its size
    /// (RFC 7296, section 3.16). Fields that `parse` would not produce, or a
    /// message over 65535 octets, are `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let valid = match (self.code, self.kind) {
            (REQUEST | RESPONSE, Some(_)) => true,
            (SUCCESS | FAILURE, None) => self.data.is_empty(),
            _ => false,
        };
        if !valid {
            return Err(Error::Malformed);
        }
        let data_at = HEAD_LEN + usize::from(self.kind.is_some());
        let len = data_at
            .checked_add(self.data.len())
            .ok_or(Error::Malformed)?;
        let wire_len = u16::try_from(len).map_err(|_| Error::Malformed)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[0] = self.code;
        out[1] = self.identifier;
        out[2..HEAD_LEN].copy_from_slice(&wire_len.to_be_bytes());
        if let Some(kind) = self.kind {
            out[HEAD_LEN] = kind;
        }
        out[data_at..].copy_from_slice(self.data);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_16_unit_payload_constant() {
        // RFC 7296, Section 3.16: Payload type for EAP is 48
        assert_eq!(PAYLOAD, 48);
    }

    #[test]
    fn rfc7296_sec3_16_unit_code_constants() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4: Codes (1=Request, 2=Response, 3=Success, 4=Failure)
        assert_eq!(REQUEST, 1);
        assert_eq!(RESPONSE, 2);
        assert_eq!(SUCCESS, 3);
        assert_eq!(FAILURE, 4);
    }

    #[test]
    fn rfc7296_sec3_16_unit_type_identity_constant() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 5.1: Identity type is 1
        assert_eq!(TYPE_IDENTITY, 1);
    }

    #[test]
    fn rfc7296_sec3_16_unit_head_len_constant() {
        // RFC 7296, Section 3.16: Code (1 octet) + Identifier (1 octet) + Length (2 octets) = 4 octets
        assert_eq!(HEAD_LEN, 4);
    }

   #[test]
   fn rfc7296_sec3_16_unit_eap_struct_traits() {
       // RFC 7296, Section 3.16: Verify Eap struct traits (Debug, Clone, Copy, PartialEq, Eq)
       let eap1 = Eap {
           code: REQUEST,
           identifier: 0x01,
           kind: Some(TYPE_IDENTITY),
           data: b"user",
       };
       let eap2 = eap1; // Copy / Clone
       assert_eq!(eap1, eap2); // PartialEq / Eq

       struct Buf<'a>(&'a mut [u8], usize);
       impl core::fmt::Write for Buf<'_> {
           fn write_str(&mut self, s: &str) -> core::fmt::Result {
               let bytes = s.as_bytes();
               let len = bytes.len().min(self.0.len() - self.1);
               self.0[self.1..self.1 + len].copy_from_slice(&bytes[..len]);
               self.1 += len;
               Ok(())
           }
       }
       let mut storage = [0u8; 64];
       let mut buf = Buf(&mut storage, 0);
       core::fmt::write(&mut buf, format_args!("{:?}", eap1)).unwrap();
       let s = core::str::from_utf8(&buf.0[..buf.1]).unwrap();
       assert!(s.contains("Eap"));
   }

    #[test]
    fn rfc7296_sec3_16_unit_parse_valid_request_identity() {
        // RFC 7296, Section 3.16: Valid EAP Request with Identity type
        let body = [1, 0x02, 0x00, 9, TYPE_IDENTITY, b't', b'e', b's', b't'];
        let parsed = Eap::parse(&body).expect("Parsing valid EAP Request MUST succeed");
        assert_eq!(parsed.code, REQUEST);
        assert_eq!(parsed.identifier, 0x02);
        assert_eq!(parsed.kind, Some(TYPE_IDENTITY));
        assert_eq!(parsed.data, b"test");
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_valid_response_identity() {
        // RFC 7296, Section 3.16: Valid EAP Response with Identity type
        let body = [2, 0x02, 0x00, 9, TYPE_IDENTITY, b't', b'e', b's', b't'];
        let parsed = Eap::parse(&body).expect("Parsing valid EAP Response MUST succeed");
        assert_eq!(parsed.code, RESPONSE);
        assert_eq!(parsed.identifier, 0x02);
        assert_eq!(parsed.kind, Some(TYPE_IDENTITY));
        assert_eq!(parsed.data, b"test");
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_valid_request_custom_type() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 5: Valid Request with custom EAP Type (e.g. 13 for EAP-TLS)
        let body = [1, 0x03, 0x00, 7, 13, 0x20, 0x40];
        let parsed = Eap::parse(&body).expect("Parsing valid EAP Request with custom type MUST succeed");
        assert_eq!(parsed.code, REQUEST);
        assert_eq!(parsed.identifier, 0x03);
        assert_eq!(parsed.kind, Some(13));
        assert_eq!(parsed.data, &[0x20, 0x40]);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_valid_success() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.2: Valid Success message (Length = 4)
        let body = [3, 0x05, 0x00, 4];
        let parsed = Eap::parse(&body).expect("Parsing valid EAP Success MUST succeed");
        assert_eq!(parsed.code, SUCCESS);
        assert_eq!(parsed.identifier, 0x05);
        assert_eq!(parsed.kind, None);
        assert_eq!(parsed.data, &[]);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_valid_failure() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.3: Valid Failure message (Length = 4)
        let body = [4, 0x06, 0x00, 4];
        let parsed = Eap::parse(&body).expect("Parsing valid EAP Failure MUST succeed");
        assert_eq!(parsed.code, FAILURE);
        assert_eq!(parsed.identifier, 0x06);
        assert_eq!(parsed.kind, None);
        assert_eq!(parsed.data, &[]);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_empty_body() {
        // RFC 7296, Section 3.16: Empty body MUST return Error::Malformed
        let err = Eap::parse(&[]).expect_err("Empty body MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_short_body() {
        // RFC 7296, Section 3.16: Body shorter than 4 octets MUST return Error::Malformed
        let dummy = [0u8; 3];
        for len in 1..4 {
            let body = &dummy[..len];
            let err = Eap::parse(body).expect_err("Short body MUST return Error::Malformed");
            assert_eq!(err, Error::Malformed);
        }
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_request_length_4() {
        // RFC 7296, Section 3.16: Request message with Length = 4 (missing Type) MUST return Error::Malformed
        let body = [1, 0x01, 0x00, 4];
        let err = Eap::parse(&body).expect_err("Request without Type MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_response_length_4() {
        // RFC 7296, Section 3.16: Response message with Length = 4 (missing Type) MUST return Error::Malformed
        let body = [2, 0x01, 0x00, 4];
        let err = Eap::parse(&body).expect_err("Response without Type MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_invalid_length_header() {
        // RFC 7296, Section 3.16: Mismatch between Length field in header and slice size MUST return Error::Malformed
        let body_too_short = [1, 0x01, 0x00, 10, TYPE_IDENTITY]; // Header length = 10, slice = 5
        assert_eq!(Eap::parse(&body_too_short), Err(Error::Malformed));

        let body_too_long = [1, 0x01, 0x00, 5, TYPE_IDENTITY, 0xAA, 0xBB]; // Header length = 5, slice = 7
        assert_eq!(Eap::parse(&body_too_long), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_unknown_code() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4: Codes other than 1, 2, 3, 4 MUST return Error::Malformed
        for code in [0, 5, 200] {
            let body = [code, 0x01, 0x00, 4];
            assert_eq!(Eap::parse(&body), Err(Error::Malformed));
        }
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_success_with_payload() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.2: Success message with extra data MUST return Error::Malformed
        let body = [3, 0x01, 0x00, 5, 0xFF];
        assert_eq!(Eap::parse(&body), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_parse_failure_with_payload() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.3: Failure message with extra data MUST return Error::Malformed
        let body = [4, 0x01, 0x00, 5, 0xFF];
        assert_eq!(Eap::parse(&body), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_request() {
        // RFC 7296, Section 3.16: Writing Request message
        let eap = Eap {
            code: REQUEST,
            identifier: 0x10,
            kind: Some(TYPE_IDENTITY),
            data: b"alice",
        };
        let mut buf = [0u8; 10];
        let len = eap.write(&mut buf).expect("Writing Request MUST succeed");
        assert_eq!(len, 10);
        assert_eq!(&buf[..10], &[1, 0x10, 0x00, 10, TYPE_IDENTITY, b'a', b'l', b'i', b'c', b'e']);
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_response() {
        // RFC 7296, Section 3.16: Writing Response message
        let eap = Eap {
            code: RESPONSE,
            identifier: 0x10,
            kind: Some(TYPE_IDENTITY),
            data: b"alice",
        };
        let mut buf = [0u8; 10];
        let len = eap.write(&mut buf).expect("Writing Response MUST succeed");
        assert_eq!(len, 10);
        assert_eq!(&buf[..10], &[2, 0x10, 0x00, 10, TYPE_IDENTITY, b'a', b'l', b'i', b'c', b'e']);
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_success() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.2: Writing Success message
        let eap = Eap {
            code: SUCCESS,
            identifier: 0x10,
            kind: None,
            data: &[],
        };
        let mut buf = [0u8; 4];
        let len = eap.write(&mut buf).expect("Writing Success MUST succeed");
        assert_eq!(len, 4);
        assert_eq!(buf, [3, 0x10, 0x00, 4]);
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_failure() {
        // RFC 7296, Section 3.16 / RFC 3748, Section 4.3: Writing Failure message
        let eap = Eap {
            code: FAILURE,
            identifier: 0x10,
            kind: None,
            data: &[],
        };
        let mut buf = [0u8; 4];
        let len = eap.write(&mut buf).expect("Writing Failure MUST succeed");
        assert_eq!(len, 4);
        assert_eq!(buf, [4, 0x10, 0x00, 4]);
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_request_missing_kind() {
        // RFC 7296, Section 3.16: Request without kind MUST return Error::Malformed
        let eap = Eap {
            code: REQUEST,
            identifier: 0x01,
            kind: None,
            data: &[],
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_response_missing_kind() {
        // RFC 7296, Section 3.16: Response without kind MUST return Error::Malformed
        let eap = Eap {
            code: RESPONSE,
            identifier: 0x01,
            kind: None,
            data: &[],
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_success_with_kind() {
        // RFC 7296, Section 3.16: Success with kind MUST return Error::Malformed
        let eap = Eap {
            code: SUCCESS,
            identifier: 0x01,
            kind: Some(TYPE_IDENTITY),
            data: &[],
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_failure_with_kind() {
        // RFC 7296, Section 3.16: Failure with kind MUST return Error::Malformed
        let eap = Eap {
            code: FAILURE,
            identifier: 0x01,
            kind: Some(TYPE_IDENTITY),
            data: &[],
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_success_with_data() {
        // RFC 7296, Section 3.16: Success with non-empty data MUST return Error::Malformed
        let eap = Eap {
            code: SUCCESS,
            identifier: 0x01,
            kind: None,
            data: b"invalid",
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_failure_with_data() {
        // RFC 7296, Section 3.16: Failure with non-empty data MUST return Error::Malformed
        let eap = Eap {
            code: FAILURE,
            identifier: 0x01,
            kind: None,
            data: b"invalid",
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_invalid_code() {
        // RFC 7296, Section 3.16: Invalid EAP Code MUST return Error::Malformed
        let eap = Eap {
            code: 0,
            identifier: 0x01,
            kind: Some(TYPE_IDENTITY),
            data: &[],
        };
        let mut buf = [0u8; 10];
        assert_eq!(eap.write(&mut buf), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_buffer_too_small() {
        // RFC 7296, Section 3.16: Output buffer smaller than required MUST return Error::BufferTooSmall
        let eap = Eap {
            code: REQUEST,
            identifier: 0x01,
            kind: Some(TYPE_IDENTITY),
            data: b"1234",
        };
        let mut buf = [0u8; 8]; // Required: 4 + 1 + 4 = 9 bytes
        assert_eq!(eap.write(&mut buf), Err(Error::BufferTooSmall));
    }

    #[test]
    fn rfc7296_sec3_16_unit_write_exact_buffer_size() {
        // RFC 7296, Section 3.16: Output buffer of exact required size MUST succeed
        let eap = Eap {
            code: REQUEST,
            identifier: 0x01,
            kind: Some(TYPE_IDENTITY),
            data: b"1234",
        };
        let mut buf = [0u8; 9];
        let len = eap.write(&mut buf).expect("Writing with exact buffer size MUST succeed");
        assert_eq!(len, 9);
    }
}
