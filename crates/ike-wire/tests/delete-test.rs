use ike_wire::delete::{Delete, PAYLOAD, PROTOCOL_AH, PROTOCOL_ESP, PROTOCOL_IKE};
use ike_wire::Error;

// RFC 7296, Section 3.11: Delete Payload
// "The Delete Payload, denoted D in this document, contains a list of Security Association (SA)
// Security Parameter Indexes (SPIs) that the sender has removed from its SA database and
// that the receiver SHOULD also remove."
//
// Delete Payload Format (RFC 7296, Section 3.11):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Protocol ID   | SPI Size      |          Num of SPIs          |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                             SPIs                              ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// --- RFC Constants Tests ---

#[test]
fn rfc7296_sec3_11_payload_type_constant() {
    // RFC 7296, Section 3.2 & Section 3.11: Delete Payload type MUST be 42
    assert_eq!(PAYLOAD, 42);
}

#[test]
fn rfc7296_sec3_11_protocol_constants() {
    // RFC 7296, Section 3.11: Protocol IDs: IKE = 1, AH = 2, ESP = 3
    assert_eq!(PROTOCOL_IKE, 1);
    assert_eq!(PROTOCOL_AH, 2);
    assert_eq!(PROTOCOL_ESP, 3);
}

// --- Delete::parse Positive Scenarios ---

#[test]
fn rfc7296_sec3_11_parse_valid_ike_delete() {
    // RFC 7296, Section 3.11: "For deleting an IKE SA, the Protocol ID MUST be set to 1 (IKE),
    // SPI Size MUST be set to 0, and Num of SPIs MUST be set to 0."
    let body = [PROTOCOL_IKE, 0, 0, 0];
    let result = Delete::parse(&body).expect("Valid IKE Delete payload body MUST parse successfully");
    assert_eq!(result, Delete::Ike);
}

#[test]
fn rfc7296_sec3_11_parse_valid_child_ah_single_spi() {
    // RFC 7296, Section 3.11: Child SA Delete with AH protocol (2) and 1 4-octet SPI
    let body = [
        PROTOCOL_AH, // Protocol ID: AH (2)
        4,           // SPI Size: 4 octets
        0, 1,        // Num of SPIs: 1
        0x01, 0x02, 0x03, 0x04, // SPI 1
    ];
    let result = Delete::parse(&body).expect("Valid AH Child Delete with 1 SPI MUST parse successfully");
    assert_eq!(
        result,
        Delete::Child {
            protocol: PROTOCOL_AH,
            spis: &[[0x01, 0x02, 0x03, 0x04]],
        }
    );
}

#[test]
fn rfc7296_sec3_11_parse_valid_child_esp_single_spi() {
    // RFC 7296, Section 3.11: Child SA Delete with ESP protocol (3) and 1 4-octet SPI
    let body = [
        PROTOCOL_ESP, // Protocol ID: ESP (3)
        4,            // SPI Size: 4 octets
        0, 1,         // Num of SPIs: 1
        0xAA, 0xBB, 0xCC, 0xDD, // SPI 1
    ];
    let result = Delete::parse(&body).expect("Valid ESP Child Delete with 1 SPI MUST parse successfully");
    assert_eq!(
        result,
        Delete::Child {
            protocol: PROTOCOL_ESP,
            spis: &[[0xAA, 0xBB, 0xCC, 0xDD]],
        }
    );
}

#[test]
fn rfc7296_sec3_11_parse_valid_child_esp_multiple_spis() {
    // RFC 7296, Section 3.11: Child SA Delete with ESP protocol and multiple SPIs (3 SPIs)
    let body = [
        PROTOCOL_ESP, // Protocol ID: ESP (3)
        4,            // SPI Size: 4 octets
        0, 3,         // Num of SPIs: 3
        0x11, 0x11, 0x11, 0x11, // SPI 1
        0x22, 0x22, 0x22, 0x22, // SPI 2
        0x33, 0x33, 0x33, 0x33, // SPI 3
    ];
    let result = Delete::parse(&body).expect("Valid ESP Child Delete with 3 SPIs MUST parse successfully");
    let expected_spis = [
        [0x11, 0x11, 0x11, 0x11],
        [0x22, 0x22, 0x22, 0x22],
        [0x33, 0x33, 0x33, 0x33],
    ];
    assert_eq!(
        result,
        Delete::Child {
            protocol: PROTOCOL_ESP,
            spis: &expected_spis,
        }
    );
}

// --- Delete::parse Negative Scenarios ---

#[test]
fn rfc7296_sec3_11_parse_empty_body_rejection() {
    // RFC 7296, Section 3.11: Body MUST be at least 4 octets (FIXED_LEN).
    // Empty body MUST return Error::Malformed.
    let err = Delete::parse(&[]).expect_err("Empty Delete body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_truncated_body_1_byte() {
    // RFC 7296, Section 3.11: Body shorter than 4 octets MUST return Error::Malformed.
    let err = Delete::parse(&[PROTOCOL_IKE]).expect_err("1-byte Delete body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_truncated_body_3_bytes() {
    // RFC 7296, Section 3.11: Body shorter than 4 octets MUST return Error::Malformed.
    let err = Delete::parse(&[PROTOCOL_IKE, 0, 0]).expect_err("3-byte Delete body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_ike_nonzero_spi_size_rejection() {
    // RFC 7296, Section 3.11: For Protocol IKE (1), SPI Size MUST be set to 0.
    let body = [PROTOCOL_IKE, 4, 0, 0];
    let err = Delete::parse(&body).expect_err("IKE Delete with non-zero SPI size MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_ike_nonzero_count_rejection() {
    // RFC 7296, Section 3.11: For Protocol IKE (1), Num of SPIs MUST be set to 0.
    let body = [PROTOCOL_IKE, 0, 0, 1, 0x01, 0x02, 0x03, 0x04];
    let err = Delete::parse(&body).expect_err("IKE Delete with non-zero SPI count MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_ike_trailing_data_rejection() {
    // RFC 7296, Section 3.11: For Protocol IKE (1), no SPIs are listed and body MUST NOT contain extra bytes.
    let body = [PROTOCOL_IKE, 0, 0, 0, 0xFF];
    let err = Delete::parse(&body).expect_err("IKE Delete with trailing bytes MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_ah_invalid_spi_size_zero() {
    // RFC 7296, Section 3.11: For Protocol AH (2), SPI Size MUST be 4 octets.
    let body = [PROTOCOL_AH, 0, 0, 0];
    let err = Delete::parse(&body).expect_err("AH Delete with SPI size 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_esp_invalid_spi_size_2() {
    // RFC 7296, Section 3.11: For Protocol ESP (3), SPI Size MUST be 4 octets (not 2).
    let body = [PROTOCOL_ESP, 2, 0, 1, 0x12, 0x34];
    let err = Delete::parse(&body).expect_err("ESP Delete with SPI size 2 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_unknown_protocol_zero() {
    // RFC 7296, Section 3.11: Unknown protocol ID 0 MUST return Error::Malformed.
    let body = [0, 0, 0, 0];
    let err = Delete::parse(&body).expect_err("Unknown Protocol ID 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_unknown_protocol_invalid_number() {
    // RFC 7296, Section 3.11: Unknown protocol ID 99 MUST return Error::Malformed.
    let body = [99, 4, 0, 1, 0x01, 0x02, 0x03, 0x04];
    let err = Delete::parse(&body).expect_err("Unknown Protocol ID 99 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_count_mismatch_fewer_bytes() {
    // RFC 7296, Section 3.11: Num of SPIs claims 2, but data contains only 1 SPI (4 octets).
    let body = [
        PROTOCOL_ESP,
        4,
        0, 2, // Claims 2 SPIs
        0x11, 0x22, 0x33, 0x44, // Only 1 SPI provided
    ];
    let err = Delete::parse(&body).expect_err("SPI count mismatch (too few bytes) MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_count_mismatch_extra_bytes() {
    // RFC 7296, Section 3.11: Num of SPIs claims 1, but data contains 2 SPIs (8 octets).
    let body = [
        PROTOCOL_AH,
        4,
        0, 1, // Claims 1 SPI
        0x11, 0x11, 0x11, 0x11,
        0x22, 0x22, 0x22, 0x22, // Extra SPI provided
    ];
    let err = Delete::parse(&body).expect_err("SPI count mismatch (extra bytes) MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_incomplete_spi_bytes() {
    // RFC 7296, Section 3.11: Remaining data length is not a multiple of 4 (3 trailing bytes).
    let body = [
        PROTOCOL_ESP,
        4,
        0, 1, // Claims 1 SPI
        0x11, 0x22, 0x33, // Only 3 bytes provided
    ];
    let err = Delete::parse(&body).expect_err("Incomplete SPI bytes MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_parse_child_zero_count_empty_spis() {
    // RFC 7296, Section 3.11: Child Delete with 0 SPIs listed MUST be rejected as Malformed.
    let body = [PROTOCOL_ESP, 4, 0, 0];
    let err = Delete::parse(&body).expect_err("Child Delete with count 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

// --- Delete::write Positive Scenarios ---

#[test]
fn rfc7296_sec3_11_write_valid_ike_delete() {
    // RFC 7296, Section 3.11: Serialization of Delete::Ike
    let delete = Delete::Ike;
    let mut buf = [0xFFu8; 8];
    let len = delete.write(&mut buf).expect("Writing Delete::Ike MUST succeed");

    assert_eq!(len, 4);
    assert_eq!(&buf[..4], &[PROTOCOL_IKE, 0, 0, 0]);
}

#[test]
fn rfc7296_sec3_11_write_valid_child_ah_single_spi() {
    // RFC 7296, Section 3.11: Serialization of Delete::Child for AH with 1 SPI
    let spi = [0xDE, 0xAD, 0xBE, 0xEF];
    let delete = Delete::Child {
        protocol: PROTOCOL_AH,
        spis: &[spi],
    };
    let mut buf = [0u8; 16];
    let len = delete.write(&mut buf).expect("Writing AH Delete MUST succeed");

    assert_eq!(len, 8);
    assert_eq!(buf[0], PROTOCOL_AH);
    assert_eq!(buf[1], 4); // SPI Size: 4
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 1); // Num of SPIs: 1
    assert_eq!(&buf[4..8], &spi);
}

#[test]
fn rfc7296_sec3_11_write_valid_child_esp_multiple_spis() {
    // RFC 7296, Section 3.11: Serialization of Delete::Child for ESP with 2 SPIs
    let spi1 = [0x11, 0x22, 0x33, 0x44];
    let spi2 = [0x55, 0x66, 0x77, 0x88];
    let delete = Delete::Child {
        protocol: PROTOCOL_ESP,
        spis: &[spi1, spi2],
    };
    let mut buf = [0u8; 16];
    let len = delete.write(&mut buf).expect("Writing ESP Delete with 2 SPIs MUST succeed");

    assert_eq!(len, 12);
    assert_eq!(buf[0], PROTOCOL_ESP);
    assert_eq!(buf[1], 4);
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 2);
    assert_eq!(&buf[4..8], &spi1);
    assert_eq!(&buf[8..12], &spi2);
}

// --- Delete::write Negative Scenarios ---

#[test]
fn rfc7296_sec3_11_write_child_invalid_protocol_ike() {
    // RFC 7296, Section 3.11: Delete::Child with protocol set to IKE (1) is invalid.
    let spi = [0x01, 0x02, 0x03, 0x04];
    let delete = Delete::Child {
        protocol: PROTOCOL_IKE,
        spis: &[spi],
    };
    let mut buf = [0u8; 16];
    let err = delete.write(&mut buf).expect_err("Delete::Child with protocol IKE MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_write_child_invalid_protocol_unknown() {
    // RFC 7296, Section 3.11: Delete::Child with unknown protocol ID (e.g. 255) is invalid.
    let spi = [0x01, 0x02, 0x03, 0x04];
    let delete = Delete::Child {
        protocol: 255,
        spis: &[spi],
    };
    let mut buf = [0u8; 16];
    let err = delete.write(&mut buf).expect_err("Delete::Child with unknown protocol MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_write_child_empty_spis_rejection() {
    // RFC 7296, Section 3.11: Delete::Child with empty SPIs list MUST return Error::Malformed.
    let delete = Delete::Child {
        protocol: PROTOCOL_ESP,
        spis: &[],
    };
    let mut buf = [0u8; 16];
    let err = delete.write(&mut buf).expect_err("Delete::Child with empty SPIs MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_11_write_ike_buffer_too_small() {
    // RFC 7296, Section 3.11: Output buffer size 3 (needed 4) MUST return Error::BufferTooSmall.
    let delete = Delete::Ike;
    let mut buf = [0u8; 3];
    let err = delete.write(&mut buf).expect_err("Buffer too small for IKE Delete MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_11_write_child_buffer_too_small() {
    // RFC 7296, Section 3.11: Output buffer size 7 (needed 8) MUST return Error::BufferTooSmall.
    let spi = [0x11, 0x22, 0x33, 0x44];
    let delete = Delete::Child {
        protocol: PROTOCOL_AH,
        spis: &[spi],
    };
    let mut buf = [0u8; 7];
    let err = delete.write(&mut buf).expect_err("Buffer too small for Child Delete MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}
