use ike_wire::{auth, Error};

// RFC 7296, Section 3.8: Authentication Payload
// "The Authentication payload, denoted AUTH in this document, contains data used for authentication purposes."
//
// RFC 7427, Section 3: Digital Signature Authentication Method
//
// Payload format (RFC 7296, Section 3.8):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Auth Method   |                RESERVED                       |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                      Authentication Data                      ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_8_auth_payload_constant() {
    // RFC 7296, Section 3.8: Authentication Payload type is 39 (AUTH)
    assert_eq!(auth::PAYLOAD, 39);
}

#[test]
fn rfc7296_sec3_8_auth_method_constants() {
    // RFC 7296, Section 3.8: RSA Digital Signature (1), Shared Key MIC (2)
    assert_eq!(auth::RSA_SIGNATURE, 1);
    assert_eq!(auth::SHARED_KEY_MIC, 2);
    // RFC 7427, Section 3: Digital Signature (14)
    assert_eq!(auth::DIGITAL_SIGNATURE, 14);
}

#[test]
fn rfc7296_sec3_8_valid_auth_parsing_rsa() {
    // RFC 7296, Section 3.8: Parse valid AUTH body with RSA Digital Signature method (1)
    let auth_data = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let mut body = Vec::with_capacity(4 + auth_data.len());
    body.extend_from_slice(&[auth::RSA_SIGNATURE, 0x00, 0x00, 0x00]); // Auth Method + 3 octets RESERVED
    body.extend_from_slice(&auth_data);

    let parsed = auth::Auth::parse(&body).expect("Valid RSA AUTH body MUST be parsed successfully");
    assert_eq!(parsed.method, auth::RSA_SIGNATURE);
    assert_eq!(parsed.data, &auth_data);
}

#[test]
fn rfc7296_sec3_8_valid_auth_parsing_shared_key() {
    // RFC 7296, Section 3.8: Parse valid AUTH body with Shared Key MIC method (2)
    let auth_data = [0xA1, 0xB2, 0xC3, 0xD4];
    let mut body = Vec::with_capacity(4 + auth_data.len());
    body.extend_from_slice(&[auth::SHARED_KEY_MIC, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&auth_data);

    let parsed = auth::Auth::parse(&body).expect("Valid Shared Key MIC AUTH body MUST be parsed successfully");
    assert_eq!(parsed.method, auth::SHARED_KEY_MIC);
    assert_eq!(parsed.data, &auth_data);
}

#[test]
fn rfc7427_sec3_valid_auth_parsing_digital_signature() {
    // RFC 7427, Section 3: Parse valid AUTH body with Digital Signature method (14)
    let auth_data = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86];
    let mut body = Vec::with_capacity(4 + auth_data.len());
    body.extend_from_slice(&[auth::DIGITAL_SIGNATURE, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&auth_data);

    let parsed = auth::Auth::parse(&body).expect("Valid Digital Signature AUTH body MUST be parsed successfully");
    assert_eq!(parsed.method, auth::DIGITAL_SIGNATURE);
    assert_eq!(parsed.data, &auth_data);
}

#[test]
fn rfc7296_sec3_8_reserved_field_ignored_on_receipt() {
    // RFC 7296, Section 3.8: "RESERVED (3 octets) - MUST be sent as zero; MUST be ignored on receipt."
    // Non-zero RESERVED field (0xFF, 0xAA, 0x55) MUST NOT cause parsing failure.
    let auth_data = [0x01, 0x02, 0x03, 0x04];
    let mut body = Vec::new();
    body.extend_from_slice(&[auth::RSA_SIGNATURE, 0xFF, 0xAA, 0x55]); // Dirty RESERVED field
    body.extend_from_slice(&auth_data);

    let parsed = auth::Auth::parse(&body).expect("Non-zero RESERVED field MUST be ignored on receipt");
    assert_eq!(parsed.method, auth::RSA_SIGNATURE);
    assert_eq!(parsed.data, &auth_data);
}

#[test]
fn rfc7296_sec3_8_empty_body_rejection() {
    // RFC 7296, Section 3.8: Empty AUTH body MUST return Error::Malformed
    let empty = [];
    let err = auth::Auth::parse(&empty).expect_err("Empty AUTH body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_truncated_header_1_byte() {
    // RFC 7296, Section 3.8: Body shorter than 4-octet fixed header MUST be rejected.
    let body = [0x01];
    let err = auth::Auth::parse(&body).expect_err("1-byte truncated AUTH body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_truncated_header_2_bytes() {
    // RFC 7296, Section 3.8: Body with 2 octets MUST be rejected.
    let body = [0x01, 0x00];
    let err = auth::Auth::parse(&body).expect_err("2-byte truncated AUTH body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_truncated_header_3_bytes() {
    // RFC 7296, Section 3.8: Body with 3 octets MUST be rejected.
    let body = [0x01, 0x00, 0x00];
    let err = auth::Auth::parse(&body).expect_err("3-byte truncated AUTH body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_exact_4_bytes_no_data_rejection() {
    // RFC 7296, Section 3.8: AUTH payload containing only 4 octets header with 0 octets of Authentication Data MUST be rejected.
    let body = [0x01, 0x00, 0x00, 0x00];
    let err = auth::Auth::parse(&body).expect_err("AUTH body with 0 octets of Authentication Data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_valid_auth_write() {
    // RFC 7296, Section 3.8: Serialization of valid AUTH payload body
    let auth_data = [0xDE, 0xAD, 0xBE, 0xEF];
    let auth_obj = auth::Auth {
        method: auth::RSA_SIGNATURE,
        data: &auth_data,
    };

    let mut buf = [0u8; 16];
    let len = auth_obj.write(&mut buf).expect("Writing valid AUTH payload MUST succeed");

    assert_eq!(len, 4 + auth_data.len());
    assert_eq!(buf[0], auth::RSA_SIGNATURE);
    assert_eq!(&buf[1..4], &[0x00, 0x00, 0x00]); // RESERVED octets MUST be 0
    assert_eq!(&buf[4..len], &auth_data);
}

#[test]
fn rfc7296_sec3_8_write_must_zero_reserved_field() {
    // RFC 7296, Section 3.8: "RESERVED (3 octets) - MUST be sent as zero"
    // Pre-fill buffer with dirty data (0xFF) to ensure write zeroes out RESERVED octets.
    let auth_data = [0xAA, 0xBB];
    let auth_obj = auth::Auth {
        method: auth::SHARED_KEY_MIC,
        data: &auth_data,
    };

    let mut buf = [0xFFu8; 10];
    let len = auth_obj.write(&mut buf).expect("Writing AUTH payload MUST succeed");

    assert_eq!(len, 6);
    assert_eq!(buf[0], auth::SHARED_KEY_MIC);
    assert_eq!(&buf[1..4], &[0x00, 0x00, 0x00], "RESERVED octets MUST be written as zero");
    assert_eq!(&buf[4..len], &auth_data);
}

#[test]
fn rfc7296_sec3_8_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.8: AUTH payload serialization and parsing roundtrip
    let orig_data = [0x01, 0x02, 0x03, 0x04, 0x05];
    let orig_auth = auth::Auth {
        method: auth::DIGITAL_SIGNATURE,
        data: &orig_data,
    };

    let mut buf = [0u8; 32];
    let len = orig_auth.write(&mut buf).expect("Write MUST succeed");

    let parsed_auth = auth::Auth::parse(&buf[..len]).expect("Parse of serialized AUTH buffer MUST succeed");
    assert_eq!(parsed_auth.method, orig_auth.method);
    assert_eq!(parsed_auth.data, orig_auth.data);
}

#[test]
fn rfc7296_sec3_8_write_empty_data_rejection() {
    // RFC 7296, Section 3.8: Writing AUTH payload with empty Authentication Data MUST fail
    let auth_obj = auth::Auth {
        method: auth::RSA_SIGNATURE,
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = auth_obj.write(&mut buf).expect_err("Writing AUTH payload with empty data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_8_write_buffer_too_small_header() {
    // RFC 7296, Section 3.8: Buffer smaller than fixed 4-octet header MUST return BufferTooSmall
    let auth_data = [0x01, 0x02];
    let auth_obj = auth::Auth {
        method: auth::RSA_SIGNATURE,
        data: &auth_data,
    };

    let mut buf = [0u8; 3]; // Needs 4 + 2 = 6 octets, buffer is 3
    let err = auth_obj.write(&mut buf).expect_err("Writing to 3-byte buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_8_write_buffer_too_small_exact_header() {
    // RFC 7296, Section 3.8: Buffer of 4 octets when data exists MUST return BufferTooSmall
    let auth_data = [0x01, 0x02];
    let auth_obj = auth::Auth {
        method: auth::RSA_SIGNATURE,
        data: &auth_data,
    };

    let mut buf = [0u8; 4]; // Needs 6 octets, buffer is 4
    let err = auth_obj.write(&mut buf).expect_err("Writing to 4-byte buffer when data exists MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_8_write_buffer_too_small_partial_data() {
    // RFC 7296, Section 3.8: Buffer smaller than 4 + data.len() MUST return BufferTooSmall
    let auth_data = [0x01, 0x02, 0x03, 0x04];
    let auth_obj = auth::Auth {
        method: auth::RSA_SIGNATURE,
        data: &auth_data,
    };

    let mut buf = [0u8; 7]; // Needs 4 + 4 = 8 octets, buffer is 7
    let err = auth_obj.write(&mut buf).expect_err("Writing to a small buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}