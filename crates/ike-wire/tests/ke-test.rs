use ike_wire::{ke, Error};

// RFC 7296, Section 3.4: Key Exchange Payload
// "The Key Exchange payload, denoted KE in this document, is used to exchange
// Diffie-Hellman public values or other key exchange data."
//
// Payload format (RFC 7296, Section 3.4):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |   Diffie-Hellman Group Num    |           RESERVED            |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                       Key Exchange Data                       ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_2_ke_payload_constant() {
    // RFC 7296, Section 3.2: Key Exchange Payload type is 34 (KE)
    assert_eq!(ke::PAYLOAD, 34);
}

#[test]
fn rfc7296_sec3_4_valid_ke_payload_parsing() {
    // RFC 7296, Section 3.4: Parse valid KE body for DH Group 14 (MODP 2048)
    // 2 bytes DH Group (14 = 0x000E) + 2 bytes RESERVED (0x0000) + 256 bytes key exchange data
    let mut body = Vec::with_capacity(4 + 256);
    body.extend_from_slice(&14u16.to_be_bytes()); // Group 14
    body.extend_from_slice(&[0x00, 0x00]); // RESERVED
    let dh_data = [0xABu8; 256];
    body.extend_from_slice(&dh_data);

    let parsed = ke::Ke::parse(&body).expect("Valid KE payload body MUST be parsed successfully");
    assert_eq!(parsed.group, 14);
    assert_eq!(parsed.data, &dh_data);
}

#[test]
fn rfc7296_sec3_4_ecp256_ke_payload_parsing() {
    // RFC 7296, Section 3.4: Parse valid KE body for DH Group 19 (256-bit Random ECP)
    // 2 bytes DH Group (19 = 0x0013) + 2 bytes RESERVED (0x0000) + 64 bytes key exchange data
    let mut body = Vec::with_capacity(4 + 64);
    body.extend_from_slice(&19u16.to_be_bytes()); // Group 19
    body.extend_from_slice(&[0x00, 0x00]); // RESERVED
    let ecp_data = [0x42u8; 64];
    body.extend_from_slice(&ecp_data);

    let parsed = ke::Ke::parse(&body).expect("Valid KE ECP256 body MUST be parsed successfully");
    assert_eq!(parsed.group, 19);
    assert_eq!(parsed.data, &ecp_data);
}

#[test]
fn rfc7296_sec3_4_reserved_field_ignored_on_receipt() {
    // RFC 7296, Section 3.4: "RESERVED (2 octets) - MUST be sent as zero; MUST be ignored on receipt."
    // Non-zero RESERVED field (e.g. 0xFFFF) MUST NOT cause parsing failure.
    let mut body = Vec::new();
    body.extend_from_slice(&14u16.to_be_bytes());
    body.extend_from_slice(&[0xFF, 0xFF]); // Dirty RESERVED field
    let dh_data = [0x12, 0x34, 0x56, 0x78];
    body.extend_from_slice(&dh_data);

    let parsed = ke::Ke::parse(&body).expect("Non-zero RESERVED field MUST be ignored on receipt");
    assert_eq!(parsed.group, 14);
    assert_eq!(parsed.data, &dh_data);
}

#[test]
fn rfc7296_sec3_4_empty_body_rejection() {
    // RFC 7296, Section 3.4: Empty KE body is invalid.
    let empty = [];
    let err = ke::Ke::parse(&empty).expect_err("Empty KE body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_truncated_header_1_byte() {
    // RFC 7296, Section 3.4: Body shorter than 4-octet fixed header MUST be rejected.
    let body = [0x00];
    let err = ke::Ke::parse(&body).expect_err("1-byte truncated KE body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_truncated_header_2_bytes() {
    // RFC 7296, Section 3.4: Body with only DH Group Num (2 octets) MUST be rejected.
    let body = [0x00, 0x0E];
    let err = ke::Ke::parse(&body).expect_err("2-byte truncated KE body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_truncated_header_3_bytes() {
    // RFC 7296, Section 3.4: Body with 3 octets (group + 1 byte reserved) MUST be rejected.
    let body = [0x00, 0x0E, 0x00];
    let err = ke::Ke::parse(&body).expect_err("3-byte truncated KE body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_exact_4_bytes_no_data_rejection() {
    // RFC 7296, Section 3.4: "The length of the Key Exchange Data MUST be the length of the public value for the specified Diffie-Hellman group."
    // A KE body containing only 4 octets header with 0 octets data MUST be rejected.
    let body = [0x00, 0x0E, 0x00, 0x00];
    let err = ke::Ke::parse(&body).expect_err("KE body with 0 bytes of Key Exchange Data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_valid_ke_write() {
    // RFC 7296, Section 3.4: Serialization of valid KE payload body
    let dh_data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let ke_obj = ke::Ke {
        group: 14,
        data: &dh_data,
    };

    let mut buf = [0u8; 16];
    let written_len = ke_obj.write(&mut buf).expect("Writing valid KE payload MUST succeed");

    assert_eq!(written_len, 4 + dh_data.len());
    // DH Group Num (14 = 0x000E)
    assert_eq!(&buf[0..2], &14u16.to_be_bytes());
    // RESERVED (MUST be zero)
    assert_eq!(&buf[2..4], &[0x00, 0x00]);
    // Key Exchange Data
    assert_eq!(&buf[4..written_len], &dh_data);
}

#[test]
fn rfc7296_sec3_4_write_must_zero_reserved_field() {
    // RFC 7296, Section 3.4: "RESERVED (2 octets) - MUST be sent as zero"
    // Pre-fill buffer with dirty data (0xFF) to ensure write zeroes out RESERVED octets.
    let dh_data = [0xAA, 0xBB];
    let ke_obj = ke::Ke {
        group: 19,
        data: &dh_data,
    };

    let mut buf = [0xFFu8; 10];
    let written_len = ke_obj.write(&mut buf).expect("Writing KE payload MUST succeed");

    assert_eq!(written_len, 6);
    assert_eq!(&buf[2..4], &[0x00, 0x00], "RESERVED octets MUST be written as zero");
}

#[test]
fn rfc7296_sec3_4_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.4: Write and parse roundtrip test
    let orig_data = [0xDE, 0xAD, 0xBE, 0xEF];
    let orig_ke = ke::Ke {
        group: 14,
        data: &orig_data,
    };

    let mut buf = [0u8; 32];
    let len = orig_ke.write(&mut buf).expect("Write MUST succeed");

    let parsed_ke = ke::Ke::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_ke.group, orig_ke.group);
    assert_eq!(parsed_ke.data, orig_ke.data);
}

#[test]
fn rfc7296_sec3_4_write_empty_data_rejection() {
    // RFC 7296, Section 3.4: KE payload with empty data MUST NOT be written.
    let ke_obj = ke::Ke {
        group: 14,
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = ke_obj.write(&mut buf).expect_err("Writing KE payload with empty data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_4_write_buffer_too_small() {
    // RFC 7296, Section 3.4: Buffer smaller than required size MUST return BufferTooSmall.
    let dh_data = [0x01, 0x02, 0x03, 0x04];
    let ke_obj = ke::Ke {
        group: 14,
        data: &dh_data,
    };

    let mut buf = [0u8; 7]; // Needs 4 + 4 = 8 bytes, only 7 provided
    let err = ke_obj.write(&mut buf).expect_err("Writing to a small buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_4_write_buffer_exact_4_bytes_rejection() {
    // RFC 7296, Section 3.4: Buffer with only 4 bytes when data exists MUST return BufferTooSmall.
    let dh_data = [0x01, 0x02];
    let ke_obj = ke::Ke {
        group: 14,
        data: &dh_data,
    };

    let mut buf = [0u8; 4]; // Needs 6 bytes
    let err = ke_obj.write(&mut buf).expect_err("Writing to 4-byte buffer when data exists MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}