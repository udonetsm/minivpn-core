use ike_wire::notify::{self, Notify};
use ike_wire::Error;
// RFC 7296, Section 3.10: Notify Payload Body
// "The Notify payload, denoted N in this document, is used to transmit informational
// data, such as error conditions and state changes, to the IKE peer."
//
// Payload format (RFC 7296, Section 3.10):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |  Protocol ID  |   SPI Size    |      Notify Message Type      |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                Security Parameter Index (SPI)                 ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                       Notification Data                       ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_2_notify_payload_constant() {
    // RFC 7296, Section 3.2 & Section 3.10: Notify Payload type is 41
    assert_eq!(notify::PAYLOAD, 41);
}

#[test]
fn rfc7296_sec3_10_1_notify_error_types_constants() {
    // RFC 7296, Section 3.10.1: Error Types (1 - 16383)
    assert_eq!(notify::NO_PROPOSAL_CHOSEN, 14);
    assert_eq!(notify::INVALID_KE_PAYLOAD, 17);
    assert_eq!(notify::AUTHENTICATION_FAILED, 24);
    assert_eq!(notify::NO_ADDITIONAL_SAS, 35);
    assert_eq!(notify::INTERNAL_ADDRESS_FAILURE, 36);
    assert_eq!(notify::TS_UNACCEPTABLE, 38);
}

#[test]
fn rfc7296_sec3_10_1_notify_status_types_constants() {
    // RFC 7296, Section 3.10.1: Status Types (16384 - 65535)
    assert_eq!(notify::NAT_DETECTION_SOURCE_IP, 16388);
    assert_eq!(notify::NAT_DETECTION_DESTINATION_IP, 16389);
    assert_eq!(notify::COOKIE, 16390);
    assert_eq!(notify::REKEY_SA, 16393);
    // RFC 4555
    assert_eq!(notify::MOBIKE_SUPPORTED, 16396);
    assert_eq!(notify::UPDATE_SA_ADDRESSES, 16400);
    // RFC 7427
    assert_eq!(notify::SIGNATURE_HASH_ALGORITHMS, 16431);
}

#[test]
fn rfc7296_sec3_10_1_is_error_type_classification() {
    // RFC 7296, Section 3.10.1: "Notify Message Types in the range 1 to 16383 are Error Types."
    // "Notify Message Types in the range 16384 to 65535 are Status Types."
    let error_types = [
        1,
        notify::NO_PROPOSAL_CHOSEN,
        notify::INVALID_KE_PAYLOAD,
        notify::AUTHENTICATION_FAILED,
        notify::NO_ADDITIONAL_SAS,
        notify::INTERNAL_ADDRESS_FAILURE,
        notify::TS_UNACCEPTABLE,
        16383,
    ];

    for &kind in &error_types {
        let n = Notify {
            protocol: 0,
            kind,
            spi: &[],
            data: &[],
        };
        assert!(
            n.is_error(),
            "Notify Message Type {kind} MUST be classified as an Error Type per RFC 7296 Section 3.10.1"
        );
    }

    let status_types = [
        16384,
        notify::NAT_DETECTION_SOURCE_IP,
        notify::NAT_DETECTION_DESTINATION_IP,
        notify::COOKIE,
        notify::REKEY_SA,
        notify::MOBIKE_SUPPORTED,
        notify::UPDATE_SA_ADDRESSES,
        notify::SIGNATURE_HASH_ALGORITHMS,
        65535,
    ];

    for &kind in &status_types {
        let n = Notify {
            protocol: 0,
            kind,
            spi: &[],
            data: &[],
        };
        assert!(
            !n.is_error(),
            "Notify Message Type {kind} MUST be classified as a Status Type per RFC 7296 Section 3.10.1"
        );
    }
}

#[test]
fn rfc7296_sec3_10_valid_notify_no_spi_no_data() {
    // RFC 7296, Section 3.10: Valid Notify with SPI Size = 0 and no Notification Data
    // Protocol ID = 0, SPI Size = 0, Notify Message Type = NO_PROPOSAL_CHOSEN (14)
    let body = [0x00, 0x00, 0x00, 0x0e];

    let n = Notify::parse(&body).expect("Valid 4-byte Notify body with no SPI MUST be parsed successfully");
    assert_eq!(n.protocol, 0);
    assert_eq!(n.kind, notify::NO_PROPOSAL_CHOSEN);
    assert_eq!(n.spi, &[]);
    assert_eq!(n.data, &[]);
}

#[test]
fn rfc7296_sec3_10_valid_notify_no_spi_with_data() {
    // RFC 7296, Section 3.10: Valid Notify with SPI Size = 0 and Notification Data present
    // Protocol ID = 0, SPI Size = 0, Notify Message Type = COOKIE (16390), Data = [0x01, 0x02, 0x03, 0x04]
    let mut body = vec![0x00, 0x00, 0x40, 0x06];
    let cookie_data = [0x01, 0x02, 0x03, 0x04];
    body.extend_from_slice(&cookie_data);

    let n = Notify::parse(&body).expect("Valid Notify body with COOKIE data MUST be parsed successfully");
    assert_eq!(n.protocol, 0);
    assert_eq!(n.kind, notify::COOKIE);
    assert_eq!(n.spi, &[]);
    assert_eq!(n.data, &cookie_data);
}

#[test]
fn rfc7296_sec3_10_protocol_ignored_when_no_spi() {
    // RFC 7296, Section 3.10: "If no SPI is included, this field MUST be sent as zero and MUST be ignored on receipt."
    // Protocol ID in body = 1 (AH), but SPI Size = 0. Receiver MUST ignore Protocol ID and treat it as 0.
    let body = [0x01, 0x00, 0x40, 0x06]; // Protocol 1, SPI Size 0, COOKIE (16390)

    let n = Notify::parse(&body).expect("Notify body with SPI Size = 0 MUST be parsed successfully");
    assert_eq!(
        n.protocol, 0,
        "Protocol ID MUST be ignored and set to 0 when SPI Size is 0 per RFC 7296 Section 3.10"
    );
}

#[test]
fn rfc7296_sec3_10_valid_notify_with_spi_and_data() {
    // RFC 7296, Section 3.10: Valid Notify with non-zero SPI Size and Notification Data
    // Protocol ID = 3 (ESP), SPI Size = 4, Notify Message Type = REKEY_SA (16393), SPI = [0xde, 0xad, 0xbe, 0xef], Data = [0x01, 0x02]
    let mut body = vec![0x03, 0x04, 0x40, 0x09];
    let spi = [0xde, 0xad, 0xbe, 0xef];
    let data = [0x01, 0x02];
    body.extend_from_slice(&spi);
    body.extend_from_slice(&data);

    let n = Notify::parse(&body).expect("Valid Notify with SPI and Data MUST be parsed successfully");
    assert_eq!(n.protocol, 3);
    assert_eq!(n.kind, notify::REKEY_SA);
    assert_eq!(n.spi, &spi);
    assert_eq!(n.data, &data);
}

#[test]
fn rfc7296_sec3_10_valid_notify_max_spi_size_255() {
    // RFC 7296, Section 3.10: SPI Size is 1 octet (max 255)
    let spi_len = 255;
    let mut body = vec![0x01, spi_len as u8, 0x00, 0x0e];
    let spi_bytes = vec![0xaa; spi_len];
    let notify_data = [0xbb, 0xcc];
    body.extend_from_slice(&spi_bytes);
    body.extend_from_slice(&notify_data);

    let n = Notify::parse(&body).expect("Valid Notify with 255-octet SPI MUST be parsed successfully");
    assert_eq!(n.protocol, 1);
    assert_eq!(n.kind, notify::NO_PROPOSAL_CHOSEN);
    assert_eq!(n.spi, &spi_bytes[..]);
    assert_eq!(n.data, &notify_data);
}

#[test]
fn rfc7296_sec3_10_empty_body_rejection() {
    // RFC 7296, Section 3.10: Fixed Notify header length is 4 octets. Empty body MUST return Error::Malformed.
    let empty = [];
    let err = Notify::parse(&empty).expect_err("Empty Notify body MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_short_body_1_byte_rejection() {
    // RFC 7296, Section 3.10: Fixed Notify header length is 4 octets. 1-octet body MUST return Error::Malformed.
    let body = [0x00];
    let err = Notify::parse(&body).expect_err("1-octet Notify body MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_short_body_2_bytes_rejection() {
    // RFC 7296, Section 3.10: Fixed Notify header length is 4 octets. 2-octet body MUST return Error::Malformed.
    let body = [0x00, 0x00];
    let err = Notify::parse(&body).expect_err("2-octet Notify body MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_short_body_3_bytes_rejection() {
    // RFC 7296, Section 3.10: Fixed Notify header length is 4 octets. 3-octet body MUST return Error::Malformed.
    let body = [0x00, 0x00, 0x00];
    let err = Notify::parse(&body).expect_err("3-octet Notify body MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_spi_size_exceeds_body_len_rejection() {
    // RFC 7296, Section 3.10: Body where SPI Size exceeds remaining buffer length MUST return Error::Malformed.
    // Fixed header specifies SPI Size = 10, but only 2 bytes follow header (total body length = 6).
    let body = [0x03, 0x0a, 0x00, 0x0e, 0x01, 0x02];
    let err = Notify::parse(&body).expect_err("Body with SPI Size exceeding length MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_write_notify_no_spi() {
    // RFC 7296, Section 3.10: Serialization of Notify without SPI
    // "Sent as zero without an SPI" -> Protocol ID in written buffer MUST be 0 even if struct has non-zero protocol.
    let notify_data = [0x11, 0x22, 0x33];
    let n = Notify {
        protocol: 3, // Non-zero protocol in struct
        kind: notify::COOKIE,
        spi: &[],
        data: &notify_data,
    };

    let mut buf = [0xffu8; 10];
    let len = n.write(&mut buf).expect("Writing Notify without SPI MUST succeed");

    assert_eq!(len, 7); // 4 fixed + 0 SPI + 3 data
    assert_eq!(buf[0], 0, "Protocol ID MUST be sent as zero when there is no SPI per RFC 7296 Section 3.10");
    assert_eq!(buf[1], 0); // SPI Size = 0
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), notify::COOKIE);
    assert_eq!(&buf[4..7], &notify_data);
}

#[test]
fn rfc7296_sec3_10_write_notify_with_spi() {
    // RFC 7296, Section 3.10: Serialization of Notify with SPI and Data
    let spi = [0x01, 0x02, 0x03, 0x04];
    let notify_data = [0xaa, 0xbb];
    let n = Notify {
        protocol: 3,
        kind: notify::REKEY_SA,
        spi: &spi,
        data: &notify_data,
    };

    let mut buf = [0x00u8; 10];
    let len = n.write(&mut buf).expect("Writing Notify with SPI MUST succeed");

    assert_eq!(len, 10); // 4 fixed + 4 SPI + 2 data
    assert_eq!(buf[0], 3);
    assert_eq!(buf[1], 4);
    assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), notify::REKEY_SA);
    assert_eq!(&buf[4..8], &spi);
    assert_eq!(&buf[8..10], &notify_data);
}

#[test]
fn rfc7296_sec3_10_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.10: Test roundtrip write then parse
    let spi = [0x12, 0x34, 0x56, 0x78];
    let data = [0x9a, 0xbc, 0xde, 0xf0];
    let original = Notify {
        protocol: 1,
        kind: notify::AUTHENTICATION_FAILED,
        spi: &spi,
        data: &data,
    };

    let mut buf = [0u8; 30];
    let len = original.write(&mut buf).expect("Write MUST succeed");

    let parsed = Notify::parse(&buf[..len]).expect("Parse of serialized Notify MUST succeed");
    assert_eq!(parsed, original);
}

#[test]
fn rfc7296_sec3_10_write_spi_exceeds_255_bytes_rejection() {
    // RFC 7296, Section 3.10: "An SPI over 255 octets is Malformed."
    let long_spi = vec![0x01u8; 256];
    let n = Notify {
        protocol: 1,
        kind: notify::INVALID_KE_PAYLOAD,
        spi: &long_spi,
        data: &[],
    };

    let mut buf = [0u8; 300];
    let err = n.write(&mut buf).expect_err("SPI > 255 octets MUST be rejected with Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_10_write_buffer_too_small() {
    // RFC 7296, Section 3.10: Buffer smaller than required length MUST return Error::BufferTooSmall
    let spi = [0x01, 0x02, 0x03, 0x04];
    let data = [0x05, 0x06];
    let n = Notify {
        protocol: 3,
        kind: notify::REKEY_SA,
        spi: &spi,
        data: &data,
    };

    // Total required len is 4 + 4 + 2 = 10 bytes
    for small_len in 0..10 {
        let mut buf = vec![0u8; small_len];
        let err = n.write(&mut buf).expect_err("Too small buffer MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }
}
