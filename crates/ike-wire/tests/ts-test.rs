use ike_wire::ts::{write, Range, Selector, Selectors, PAYLOAD_I, PAYLOAD_R};
use ike_wire::Error;

// RFC 7296, Section 3.13: Traffic Selector Payload
// "The Traffic Selector payload, denoted TS in this document, allows peers to identify
// packet flows for processing by IPsec security services."
//
// Payload format (RFC 7296, Section 3.13):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Number of TSs |                 RESERVED                      |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                      <Traffic Selectors>                      ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// --- RFC Payload Constants Tests ---

#[test]
fn rfc7296_sec3_2_ts_payload_constants() {
    // RFC 7296, Section 3.2: Payload types for Traffic Selectors
    // TSi (Initiator's Traffic Selector) = 44
    // TSr (Responder's Traffic Selector) = 45
    assert_eq!(PAYLOAD_I, 44);
    assert_eq!(PAYLOAD_R, 45);
}

// --- Selector Constructors ---

#[test]
fn rfc7296_sec3_13_1_selector_ipv4_constructor() {
    // RFC 7296, Section 3.13.1: Selector::ipv4 helper constructor
    // Protocol 0 (any), start port 0, end port 65535, IPv4 range.
    let start = [192, 168, 0, 1];
    let end = [192, 168, 0, 254];
    let selector = Selector::ipv4(start, end);

    assert_eq!(selector.protocol, 0);
    assert_eq!(selector.start_port, 0);
    assert_eq!(selector.end_port, 65535);
    assert_eq!(selector.range, Range::V4 { start, end });
}

// --- Selectors::parse Positive Scenarios ---

#[test]
fn rfc7296_sec3_13_parse_valid_single_v4_selector() {
    // RFC 7296, Section 3.13 & 3.13.1: Parsing TS body with 1 valid IPv4 selector
    let body = [
        1, 0, 0, 0, // Number of TSs = 1, RESERVED = [0, 0, 0]
        7,          // TS Type: TS_IPV4_ADDR_RANGE (7)
        17,         // IP Protocol ID: UDP (17)
        0, 16,      // Selector Length: 16 octets
        1, 187,     // Start Port: 443
        1, 187,     // End Port: 443
        10, 0, 0, 1,// Starting Address
        10, 0, 0, 5,// Ending Address
    ];

    let mut selectors = Selectors::parse(&body).expect("Valid TS body MUST parse successfully");
    let item = selectors.next().expect("Iterator MUST yield 1st selector").expect("Selector MUST be valid");
    assert_eq!(item.protocol, 17);
    assert_eq!(item.start_port, 443);
    assert_eq!(item.end_port, 443);
    assert_eq!(
        item.range,
        Range::V4 {
            start: [10, 0, 0, 1],
            end: [10, 0, 0, 5],
        }
    );
    assert!(selectors.next().is_none(), "Iterator MUST be exhausted after 1 selector");
}

#[test]
fn rfc7296_sec3_13_parse_valid_multiple_v4_selectors() {
    // RFC 7296, Section 3.13 & 3.13.1: Parsing TS body with 2 valid IPv4 selectors
    let body = [
        2, 0, 0, 0, // Number of TSs = 2, RESERVED = [0, 0, 0]
        // Selector 1: TCP port 80, 192.168.1.1-192.168.1.10
        7, 6, 0, 16, 0, 80, 0, 80, 192, 168, 1, 1, 192, 168, 1, 10,
        // Selector 2: UDP port 53, 192.168.2.1-192.168.2.10
        7, 17, 0, 16, 0, 53, 0, 53, 192, 168, 2, 1, 192, 168, 2, 10,
    ];

    let list: Result<Vec<_>, _> = Selectors::parse(&body).expect("Valid multi-TS body MUST parse successfully").collect();
    let selectors = list.expect("All selectors MUST parse cleanly");
    assert_eq!(selectors.len(), 2);
    assert_eq!(selectors[0].protocol, 6);
    assert_eq!(selectors[0].start_port, 80);
    assert_eq!(selectors[1].protocol, 17);
    assert_eq!(selectors[1].start_port, 53);
}

#[test]
fn rfc7296_sec3_13_parse_reserved_field_ignored() {
    // RFC 7296, Section 3.13: "RESERVED - This field MUST be sent as zero and MUST be ignored on receipt."
    let body = [
        1, 0xFF, 0xFE, 0xFD, // Number of TSs = 1, non-zero RESERVED bytes
        7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1, 10, 0, 0, 254,
    ];

    let mut selectors = Selectors::parse(&body).expect("Non-zero RESERVED bytes MUST be ignored on receipt");
    let selector = selectors.next().unwrap().unwrap();
    assert_eq!(selector.protocol, 0);
}

#[test]
fn rfc7296_sec3_13_1_parse_other_ts_type_v6_allowed_in_iterator() {
    // RFC 7296, Section 3.13.1: Non-IPv4 Traffic Selector types (e.g. IPv6 TS Type 8)
    let body = [
        1, 0, 0, 0, // Number of TSs = 1
        8,          // TS Type: TS_IPV6_ADDR_RANGE (8)
        6,          // IP Protocol ID: TCP
        0, 40,      // Selector Length: 40 octets (8 header + 16 start + 16 end)
        0, 80,      // Start Port: 80
        0, 80,      // End Port: 80
        // Starting Address (16 bytes)
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        // Ending Address (16 bytes)
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ];

    let mut selectors = Selectors::parse(&body).expect("TS body with Range::Other MUST be created");
    let item = selectors.next().unwrap().unwrap();
    assert_eq!(item.protocol, 6);
    assert_eq!(item.start_port, 80);
    assert_eq!(item.end_port, 80);
    assert_eq!(item.range, Range::Other(8));
}

// --- Selectors::parse Negative Scenarios ---

#[test]
fn rfc7296_sec3_13_parse_empty_body_rejection() {
    // RFC 7296, Section 3.13: Empty TS body MUST be rejected with Error::Malformed
    let empty = [];
    let err = Selectors::parse(&empty).expect_err("Empty TS body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_parse_short_fixed_header_rejection() {
    // RFC 7296, Section 3.13: TS body shorter than 4 octets MUST be rejected with Error::Malformed
    for len in 1..4 {
        let short = vec![1u8; len];
        let err = Selectors::parse(&short).expect_err("Body shorter than FIXED_LEN MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }
}

#[test]
fn rfc7296_sec3_13_parse_zero_number_of_tss_rejection() {
    // RFC 7296, Section 3.13: "No selectors is Malformed"
    // Number of TSs = 0 MUST return Error::Malformed
    let body = [0, 0, 0, 0];
    let err = Selectors::parse(&body).expect_err("Number of TSs = 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_1_parse_truncated_selector_header_rejection() {
    // RFC 7296, Section 3.13.1: Payload remaining after fixed header is shorter than HEAD_LEN (8 octets)
    let body = [
        1, 0, 0, 0, // Number of TSs = 1
        7, 0, 0,    // Only 3 bytes in selector (less than 8 HEAD_LEN)
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("Truncated selector header MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_1_parse_selector_len_smaller_than_head_len_rejection() {
    // RFC 7296, Section 3.13.1: Selector Length field less than HEAD_LEN (8)
    let body = [
        1, 0, 0, 0,
        7, 0, 0, 4, // Selector Length = 4 (< 8)
        0, 0, 0, 0,
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("Selector length < 8 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_1_parse_selector_len_exceeds_remaining_body_rejection() {
    // RFC 7296, Section 3.13.1: Selector Length field claims more octets than available in rest
    let body = [
        1, 0, 0, 0,
        7, 0, 0, 100, // Selector Length = 100, but only 8 octets follow
        0, 0, 0xFF, 0xFF, 10, 0, 0, 1,
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("Selector length > remaining body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_parse_ts_count_mismatch_too_few_selectors() {
    // RFC 7296, Section 3.13: Number of TSs = 2, but only 1 selector present
    let body = [
        2, 0, 0, 0, // Claims 2 selectors
        7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1, 10, 0, 0, 2, // Only 1 selector
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("Truncated payload count mismatch MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_parse_ts_count_mismatch_extra_trailing_bytes() {
    // RFC 7296, Section 3.13: Number of TSs = 1, but buffer contains 2 selectors (trailing data)
    let body = [
        1, 0, 0, 0, // Claims 1 selector
        7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1, 10, 0, 0, 2, // Selector 1
        7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 3, 10, 0, 0, 4, // Selector 2 (extra)
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("Extra trailing bytes after expected TS count MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_1_parse_v4_selector_invalid_length_rejection() {
    // RFC 7296, Section 3.13.1: TS Type 7 (IPv4) MUST have total substructure length = 16 octets
    let body = [
        1, 0, 0, 0,
        7, 0, 0, 12, // TS Type 7, but Selector Length set to 12
        0, 0, 0xFF, 0xFF, 10, 0, 0, 1,
    ];

    let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
    let err = selectors.next().unwrap().expect_err("IPv4 selector with length != 16 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

// --- write Positive Scenarios ---

#[test]
fn rfc7296_sec3_13_write_valid_single_v4_selector() {
    // RFC 7296, Section 3.13 & 3.13.1: Serialization of 1 IPv4 selector
    let selector = Selector {
        protocol: 6, // TCP
        start_port: 80,
        end_port: 80,
        range: Range::V4 {
            start: [192, 168, 1, 10],
            end: [192, 168, 1, 20],
        },
    };

    let mut out = [0u8; 32];
    let len = write(&[selector], &mut out).expect("Writing 1 valid IPv4 selector MUST succeed");

    assert_eq!(len, 20); // 4 (header) + 16 (IPv4 selector)
    assert_eq!(out[0], 1); // Number of TSs = 1
    assert_eq!(&out[1..4], &[0, 0, 0]); // RESERVED = 0
    assert_eq!(out[4], 7); // TS Type = 7 (IPv4)
    assert_eq!(out[5], 6); // IP Protocol ID = 6
    assert_eq!(u16::from_be_bytes([out[6], out[7]]), 16); // Selector Length = 16
    assert_eq!(u16::from_be_bytes([out[8], out[9]]), 80); // Start Port
    assert_eq!(u16::from_be_bytes([out[10], out[11]]), 80); // End Port
    assert_eq!(&out[12..16], &[192, 168, 1, 10]); // Start Addr
    assert_eq!(&out[16..20], &[192, 168, 1, 20]); // End Addr
}

#[test]
fn rfc7296_sec3_13_write_valid_multiple_v4_selectors() {
    // RFC 7296, Section 3.13 & 3.13.1: Serialization of 2 IPv4 selectors
    let sel1 = Selector::ipv4([10, 0, 0, 1], [10, 0, 0, 254]);
    let sel2 = Selector {
        protocol: 17, // UDP
        start_port: 53,
        end_port: 53,
        range: Range::V4 {
            start: [8, 8, 8, 8],
            end: [8, 8, 8, 8],
        },
    };

    let mut out = [0u8; 64];
    let len = write(&[sel1, sel2], &mut out).expect("Writing 2 valid IPv4 selectors MUST succeed");

    assert_eq!(len, 36); // 4 + 16 + 16
    assert_eq!(out[0], 2); // Number of TSs = 2
}

#[test]
fn rfc7296_sec3_13_write_must_zero_reserved_field() {
    // RFC 7296, Section 3.13: "RESERVED - This field MUST be sent as zero"
    let selector = Selector::ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
    let mut out = [0xFFu8; 20]; // Pre-filled with 0xFF

    let len = write(&[selector], &mut out).expect("Writing MUST succeed");
    assert_eq!(len, 20);
    assert_eq!(&out[1..4], &[0, 0, 0], "RESERVED bytes MUST be zeroed when sending per RFC 7296 Section 3.13");
}

#[test]
fn rfc7296_sec3_13_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.13: Serialize selectors and verify parse roundtrip
    let input = vec![
        Selector {
            protocol: 6,
            start_port: 443,
            end_port: 443,
            range: Range::V4 {
                start: [172, 16, 0, 1],
                end: [172, 16, 0, 255],
            },
        },
        Selector::ipv4([10, 0, 0, 1], [10, 0, 0, 100]),
    ];

    let mut buf = [0u8; 64];
    let len = write(&input, &mut buf).expect("Write MUST succeed");

    let mut selectors = Selectors::parse(&buf[..len]).expect("Parse of freshly written buffer MUST succeed");
    let parsed: Vec<Selector> = selectors.by_ref().map(|res| res.expect("Each item MUST be valid")).collect();

    assert_eq!(parsed, input);
}

// --- write Negative Scenarios ---

#[test]
fn rfc7296_sec3_13_write_empty_selectors_rejection() {
    // RFC 7296, Section 3.13: Writing empty selectors slice (count = 0) MUST return Error::Malformed
    let mut out = [0u8; 32];
    let err = write(&[], &mut out).expect_err("Empty selectors slice MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_write_range_other_rejection() {
    // RFC 7296, Section 3.13: Range::Other is not supported for encoding
    let selector = Selector {
        protocol: 0,
        start_port: 0,
        end_port: 65535,
        range: Range::Other(8), // Range::Other
    };

    let mut out = [0u8; 32];
    let err = write(&[selector], &mut out).expect_err("Selector with Range::Other MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_13_write_buffer_too_small() {
    // RFC 7296, Section 3.13: Output buffer too small to hold encoded payload MUST return Error::BufferTooSmall
    let selector = Selector::ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
    let mut out = [0u8; 19]; // Requires 20 octets, provide only 19

    let err = write(&[selector], &mut out).expect_err("Small buffer MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}
