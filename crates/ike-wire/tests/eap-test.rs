use ike_wire::{eap, Error};

// RFC 7296, Section 3.16: Extensible Authentication Protocol (EAP) Payload
//
// "The Extensible Authentication Protocol (EAP) payload, denoted EAP in this
// document, allows IKE to pass EAP messages. EAP payloads are defined in
// [EAP]."
//
// EAP Payload Format (RFC 7296, Section 3.16 / RFC 3748, Section 4):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |     Code      |  Identifier   |            Length             |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |  Type (opt)   |           Type-Data (opt)                     |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Codes (RFC 7296, Section 3.16 / RFC 3748, Section 4):
// 1 - Request
// 2 - Response
// 3 - Success
// 4 - Failure

#[test]
fn rfc7296_sec3_16_eap_payload_constant() {
    // RFC 7296, Section 3.16: EAP Payload type is 48
    assert_eq!(eap::PAYLOAD, 48);
}

#[test]
fn rfc7296_sec3_16_eap_code_constants() {
    // RFC 7296, Section 3.16: EAP Code constants
    assert_eq!(eap::REQUEST, 1);
    assert_eq!(eap::RESPONSE, 2);
    assert_eq!(eap::SUCCESS, 3);
    assert_eq!(eap::FAILURE, 4);
}

#[test]
fn rfc7296_sec3_16_eap_type_identity_constant() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 5.1: Identity type is 1
    assert_eq!(eap::TYPE_IDENTITY, 1);
}

#[test]
fn rfc7296_sec3_16_parse_valid_request_identity() {
    // RFC 7296, Section 3.16: Valid Request message with Identity type (1) and data
    // Header: Code = 1 (Request), Identifier = 0x05, Length = 10 (0x000A)
    // Body: Type = 1 (Identity), Data = "alice" (5 octets)
    let body = [1, 0x05, 0x00, 10, eap::TYPE_IDENTITY, b'a', b'l', b'i', b'c', b'e'];

    let parsed = eap::Eap::parse(&body).expect("Valid EAP Request MUST be parsed successfully");
    assert_eq!(parsed.code, eap::REQUEST);
    assert_eq!(parsed.identifier, 0x05);
    assert_eq!(parsed.kind, Some(eap::TYPE_IDENTITY));
    assert_eq!(parsed.data, b"alice");
}

#[test]
fn rfc7296_sec3_16_parse_valid_response_identity() {
    // RFC 7296, Section 3.16: Valid Response message with Identity type (1) and data
    // Header: Code = 2 (Response), Identifier = 0x05, Length = 10 (0x000A)
    // Body: Type = 1 (Identity), Data = "alice" (5 octets)
    let body = [2, 0x05, 0x00, 10, eap::TYPE_IDENTITY, b'a', b'l', b'i', b'c', b'e'];

    let parsed = eap::Eap::parse(&body).expect("Valid EAP Response MUST be parsed successfully");
    assert_eq!(parsed.code, eap::RESPONSE);
    assert_eq!(parsed.identifier, 0x05);
    assert_eq!(parsed.kind, Some(eap::TYPE_IDENTITY));
    assert_eq!(parsed.data, b"alice");
}

#[test]
fn rfc7296_sec3_16_parse_valid_request_empty_data() {
    // RFC 7296, Section 3.16: Request message with Type but empty Type-Data
    // Header: Code = 1, Identifier = 0x01, Length = 5 (4-byte header + 1-byte Type)
    let body = [1, 0x01, 0x00, 5, eap::TYPE_IDENTITY];

    let parsed = eap::Eap::parse(&body).expect("Request with empty Type-Data MUST be parsed successfully");
    assert_eq!(parsed.code, eap::REQUEST);
    assert_eq!(parsed.identifier, 0x01);
    assert_eq!(parsed.kind, Some(eap::TYPE_IDENTITY));
    assert_eq!(parsed.data, &[]);
}

#[test]
fn rfc7296_sec3_16_parse_valid_success() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 4.2:
    // Success message has Code = 3, Identifier, Length = 4, and NO Type or Type-Data.
    let body = [3, 0x0A, 0x00, 4];

    let parsed = eap::Eap::parse(&body).expect("Valid EAP Success MUST be parsed successfully");
    assert_eq!(parsed.code, eap::SUCCESS);
    assert_eq!(parsed.identifier, 0x0A);
    assert_eq!(parsed.kind, None);
    assert_eq!(parsed.data, &[]);
}

#[test]
fn rfc7296_sec3_16_parse_valid_failure() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 4.3:
    // Failure message has Code = 4, Identifier, Length = 4, and NO Type or Type-Data.
    let body = [4, 0x0B, 0x00, 4];

    let parsed = eap::Eap::parse(&body).expect("Valid EAP Failure MUST be parsed successfully");
    assert_eq!(parsed.code, eap::FAILURE);
    assert_eq!(parsed.identifier, 0x0B);
    assert_eq!(parsed.kind, None);
    assert_eq!(parsed.data, &[]);
}

#[test]
fn rfc7296_sec3_16_parse_truncated_header() {
    // RFC 7296, Section 3.16: Buffer shorter than EAP header (4 octets) MUST be rejected
    for len in 0..4 {
        let body = vec![0u8; len];
        let err = eap::Eap::parse(&body).expect_err("Truncated body MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }
}

#[test]
fn rfc7296_sec3_16_parse_request_missing_type() {
    // RFC 7296, Section 3.16: Request message MUST have a Type field (Length >= 5)
    // A Request with Length = 4 (no Type) MUST be rejected as Malformed.
    let body = [1, 0x01, 0x00, 4];

    let err = eap::Eap::parse(&body).expect_err("Request without Type field MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_parse_response_missing_type() {
    // RFC 7296, Section 3.16: Response message MUST have a Type field (Length >= 5)
    // A Response with Length = 4 (no Type) MUST be rejected as Malformed.
    let body = [2, 0x01, 0x00, 4];

    let err = eap::Eap::parse(&body).expect_err("Response without Type field MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_parse_length_mismatch_header_greater() {
    // RFC 7296, Section 3.16: Header length (10) exceeds actual buffer length (6)
    let body = [1, 0x01, 0x00, 10, eap::TYPE_IDENTITY, 0xAA];

    let err = eap::Eap::parse(&body).expect_err("Length greater than buffer MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_parse_length_mismatch_header_smaller() {
    // RFC 7296, Section 3.16: Header length (5) is smaller than actual buffer length (7)
    let body = [1, 0x01, 0x00, 5, eap::TYPE_IDENTITY, 0xAA, 0xBB];

    let err = eap::Eap::parse(&body).expect_err("Length smaller than buffer MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_parse_unknown_code() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 4: Code MUST be 1, 2, 3, or 4
    for invalid_code in [0, 5, 42, 255] {
        let body = [invalid_code, 0x01, 0x00, 4];
        let err = eap::Eap::parse(&body).expect_err("Unknown Code MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }
}

#[test]
fn rfc7296_sec3_16_parse_success_with_extra_data() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 4.2: Success MUST NOT contain Type or Type-Data
    let body = [3, 0x01, 0x00, 5, 0x01];

    let err = eap::Eap::parse(&body).expect_err("Success with extra data MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_parse_failure_with_extra_data() {
    // RFC 7296, Section 3.16 / RFC 3748, Section 4.3: Failure MUST NOT contain Type or Type-Data
    let body = [4, 0x01, 0x00, 5, 0x01];

    let err = eap::Eap::parse(&body).expect_err("Failure with extra data MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_valid_request() {
    // RFC 7296, Section 3.16: Write valid EAP Request
    let msg = eap::Eap {
        code: eap::REQUEST,
        identifier: 0x12,
        kind: Some(eap::TYPE_IDENTITY),
        data: b"user123",
    };

    let mut buf = [0u8; 16];
    let len = msg.write(&mut buf).expect("Writing valid EAP Request MUST succeed");

    assert_eq!(len, 12); // 4 (header) + 1 (type) + 7 (data)
    assert_eq!(buf[0], eap::REQUEST);
    assert_eq!(buf[1], 0x12);
    assert_eq!(&buf[2..4], &12u16.to_be_bytes());
    assert_eq!(buf[4], eap::TYPE_IDENTITY);
    assert_eq!(&buf[5..12], b"user123");
}

#[test]
fn rfc7296_sec3_16_write_valid_response() {
    // RFC 7296, Section 3.16: Write valid EAP Response
    let msg = eap::Eap {
        code: eap::RESPONSE,
        identifier: 0x12,
        kind: Some(eap::TYPE_IDENTITY),
        data: b"user123",
    };

    let mut buf = [0u8; 16];
    let len = msg.write(&mut buf).expect("Writing valid EAP Response MUST succeed");

    assert_eq!(len, 12);
    assert_eq!(buf[0], eap::RESPONSE);
    assert_eq!(buf[1], 0x12);
    assert_eq!(&buf[2..4], &12u16.to_be_bytes());
    assert_eq!(buf[4], eap::TYPE_IDENTITY);
    assert_eq!(&buf[5..12], b"user123");
}

#[test]
fn rfc7296_sec3_16_write_valid_success() {
    // RFC 7296, Section 3.16: Write valid EAP Success
    let msg = eap::Eap {
        code: eap::SUCCESS,
        identifier: 0x34,
        kind: None,
        data: &[],
    };

    let mut buf = [0u8; 8];
    let len = msg.write(&mut buf).expect("Writing valid EAP Success MUST succeed");

    assert_eq!(len, 4);
    assert_eq!(buf[0], eap::SUCCESS);
    assert_eq!(buf[1], 0x34);
    assert_eq!(&buf[2..4], &4u16.to_be_bytes());
}

#[test]
fn rfc7296_sec3_16_write_valid_failure() {
    // RFC 7296, Section 3.16: Write valid EAP Failure
    let msg = eap::Eap {
        code: eap::FAILURE,
        identifier: 0x56,
        kind: None,
        data: &[],
    };

    let mut buf = [0u8; 8];
    let len = msg.write(&mut buf).expect("Writing valid EAP Failure MUST succeed");

    assert_eq!(len, 4);
    assert_eq!(buf[0], eap::FAILURE);
    assert_eq!(buf[1], 0x56);
    assert_eq!(&buf[2..4], &4u16.to_be_bytes());
}

#[test]
fn rfc7296_sec3_16_write_request_missing_kind() {
    // RFC 7296, Section 3.16: Request MUST have a Type (kind)
    let msg = eap::Eap {
        code: eap::REQUEST,
        identifier: 0x01,
        kind: None,
        data: b"data",
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Request without kind MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_response_missing_kind() {
    // RFC 7296, Section 3.16: Response MUST have a Type (kind)
    let msg = eap::Eap {
        code: eap::RESPONSE,
        identifier: 0x01,
        kind: None,
        data: b"data",
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Response without kind MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_success_with_kind() {
    // RFC 7296, Section 3.16: Success MUST NOT have a Type (kind)
    let msg = eap::Eap {
        code: eap::SUCCESS,
        identifier: 0x01,
        kind: Some(eap::TYPE_IDENTITY),
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Success with kind MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_success_with_data() {
    // RFC 7296, Section 3.16: Success MUST NOT contain data
    let msg = eap::Eap {
        code: eap::SUCCESS,
        identifier: 0x01,
        kind: None,
        data: b"extra",
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Success with data MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_failure_with_data() {
    // RFC 7296, Section 3.16: Failure MUST NOT contain data
    let msg = eap::Eap {
        code: eap::FAILURE,
        identifier: 0x01,
        kind: None,
        data: b"extra",
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Failure with data MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_invalid_code() {
    // RFC 7296, Section 3.16: Writing message with invalid Code MUST fail
    let msg = eap::Eap {
        code: 99,
        identifier: 0x01,
        kind: Some(eap::TYPE_IDENTITY),
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = msg.write(&mut buf).expect_err("Invalid code MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_16_write_buffer_too_small() {
    // RFC 7296, Section 3.16: Output buffer smaller than message size MUST return Error::BufferTooSmall
    let msg = eap::Eap {
        code: eap::REQUEST,
        identifier: 0x01,
        kind: Some(eap::TYPE_IDENTITY),
        data: b"test",
    };

    let mut buf = [0u8; 8]; // Needs 9 bytes (4 + 1 + 4)
    let err = msg.write(&mut buf).expect_err("Insufficient buffer MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}