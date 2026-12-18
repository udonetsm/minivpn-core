use ike_wire::cp::{self, Attribute, Cp};
use ike_wire::Error;

// RFC 7296, Section 3.15: Configuration Payload Body
// "The Configuration payload, denoted CP in this document, is used to exchange
// configuration information between IKE peers."
//
// Payload format (RFC 7296, Section 3.15):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |   CFG Type    |                  RESERVED                     |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                   Configuration Attributes                    ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_2_cp_payload_constant() {
    // RFC 7296, Section 3.2: Configuration Payload type is 47 (CP)
    assert_eq!(cp::PAYLOAD, 47);
}

#[test]
fn rfc7296_sec3_15_cfg_types_constants() {
    // RFC 7296, Section 3.15: CFG Types (CFG_REQUEST = 1, CFG_REPLY = 2)
    assert_eq!(cp::CFG_REQUEST, 1);
    assert_eq!(cp::CFG_REPLY, 2);
}

#[test]
fn rfc7296_sec3_15_1_attribute_types_constants() {
    // RFC 7296, Section 3.15.1: Attribute Types (INTERNAL_IP4_ADDRESS = 1, INTERNAL_IP4_DNS = 3)
    assert_eq!(cp::INTERNAL_IP4_ADDRESS, 1);
    assert_eq!(cp::INTERNAL_IP4_DNS, 3);
}

#[test]
fn rfc7296_sec3_15_valid_cp_request_empty_attributes() {
    // RFC 7296, Section 3.15: Parse valid CP body with CFG_REQUEST and no attributes
    let body = [cp::CFG_REQUEST, 0x00, 0x00, 0x00];

    let parsed = Cp::parse(&body).expect("Valid empty CP request body MUST be parsed successfully");
    assert_eq!(parsed.kind, cp::CFG_REQUEST);

    let mut attrs = parsed.attributes;
    assert!(
        attrs.next().is_none(),
        "Empty attribute stream MUST return None"
    );
}

#[test]
fn rfc7296_sec3_15_valid_cp_request_with_attribute() {
    // RFC 7296, Section 3.15 & 3.15.1: Parse CP request asking for INTERNAL_IP4_ADDRESS (length = 0)
    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REQUEST, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&cp::INTERNAL_IP4_ADDRESS.to_be_bytes()); // Type = 1
    body.extend_from_slice(&0u16.to_be_bytes()); // Length = 0 (empty in request)

    let parsed = Cp::parse(&body).expect("Valid CP request with attribute MUST be parsed successfully");
    assert_eq!(parsed.kind, cp::CFG_REQUEST);

    let mut attrs = parsed.attributes;
    let attr = attrs
        .next()
        .expect("Attribute MUST exist")
        .expect("Attribute MUST be valid");

    assert_eq!(attr.kind, cp::INTERNAL_IP4_ADDRESS);
    assert_eq!(attr.value, &[]);
    assert!(attrs.next().is_none());
}

#[test]
fn rfc7296_sec3_15_valid_cp_reply_with_attributes() {
    // RFC 7296, Section 3.15 & 3.15.1: Parse CP reply with IP address and DNS attributes
    let ip_val = [192, 168, 1, 100];
    let dns_val = [8, 8, 8, 8];

    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REPLY, 0x00, 0x00, 0x00]);

    // Attribute 1: INTERNAL_IP4_ADDRESS (1), length 4
    body.extend_from_slice(&cp::INTERNAL_IP4_ADDRESS.to_be_bytes());
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&ip_val);

    // Attribute 2: INTERNAL_IP4_DNS (3), length 4
    body.extend_from_slice(&cp::INTERNAL_IP4_DNS.to_be_bytes());
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&dns_val);

    let parsed = Cp::parse(&body).expect("Valid CP reply MUST be parsed successfully");
    assert_eq!(parsed.kind, cp::CFG_REPLY);

    let mut attrs = parsed.attributes;

    let attr1 = attrs
        .next()
        .expect("First attribute MUST exist")
        .expect("First attribute MUST be valid");
    assert_eq!(attr1.kind, cp::INTERNAL_IP4_ADDRESS);
    assert_eq!(attr1.value, &ip_val);

    let attr2 = attrs
        .next()
        .expect("Second attribute MUST exist")
        .expect("Second attribute MUST be valid");
    assert_eq!(attr2.kind, cp::INTERNAL_IP4_DNS);
    assert_eq!(attr2.value, &dns_val);

    assert!(attrs.next().is_none());
}

#[test]
fn rfc7296_sec3_15_reserved_header_ignored_on_receipt() {
    // RFC 7296, Section 3.15: "RESERVED (3 octets) - MUST be sent as zero; MUST be ignored on receipt."
    let body = [cp::CFG_REQUEST, 0xFF, 0xAA, 0x55];

    let parsed = Cp::parse(&body).expect("Non-zero RESERVED header bytes MUST be ignored on receipt");
    assert_eq!(parsed.kind, cp::CFG_REQUEST);
}

#[test]
fn rfc7296_sec3_15_1_reserved_attribute_bit_ignored_on_receipt() {
    // RFC 7296, Section 3.15.1: "Reserved (1 bit) - MUST be set to zero when sent and MUST be ignored on receipt."
    // Set 0x8000 bit on Attribute Type 1 (0x8001)
    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REQUEST, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&0x8001u16.to_be_bytes()); // Reserved bit set
    body.extend_from_slice(&0u16.to_be_bytes()); // Length 0

    let parsed = Cp::parse(&body).expect("CP payload parsing MUST succeed");
    let mut attrs = parsed.attributes;
    let attr = attrs
        .next()
        .expect("Attribute MUST exist")
        .expect("Attribute parsing MUST succeed");

    assert_eq!(
        attr.kind, 1,
        "Reserved bit MUST be ignored, masking type to 1"
    );
}

#[test]
fn rfc7296_sec3_15_unknown_attribute_type() {
    // RFC 7296, Section 3.15: Unknown attribute types are ignored by the caller, not rejected by parser
    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REPLY, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&99u16.to_be_bytes()); // Unknown type 99
    body.extend_from_slice(&2u16.to_be_bytes()); // Length 2
    body.extend_from_slice(&[0x12, 0x34]);

    let parsed = Cp::parse(&body).expect("CP payload with unknown attribute MUST be parsed successfully");
    let mut attrs = parsed.attributes;
    let attr = attrs
        .next()
        .expect("Attribute MUST exist")
        .expect("Unknown attribute MUST be parsed successfully");

    assert_eq!(attr.kind, 99);
    assert_eq!(attr.value, &[0x12, 0x34]);
}

#[test]
fn rfc7296_sec3_15_empty_body_rejection() {
    // RFC 7296, Section 3.15: Empty CP body MUST return Error::Malformed
    let empty = [];
    let err = Cp::parse(&empty).expect_err("Empty CP body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_truncated_header_1_byte() {
    // RFC 7296, Section 3.15: Body shorter than 4-octet fixed header MUST be rejected
    let body = [cp::CFG_REQUEST];
    let err = Cp::parse(&body).expect_err("1-byte truncated CP header MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_truncated_header_3_bytes() {
    // RFC 7296, Section 3.15: Body shorter than 4-octet fixed header MUST be rejected
    let body = [cp::CFG_REQUEST, 0x00, 0x00];
    let err = Cp::parse(&body).expect_err("3-byte truncated CP header MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_1_truncated_attribute_header() {
    // RFC 7296, Section 3.15.1: Attribute header shorter than 4 octets MUST yield Error::Malformed
    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REQUEST, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&[0x00, 0x01]); // Only 2 bytes of attribute header (missing length)

    let parsed = Cp::parse(&body).expect("Header parsing MUST succeed");
    let mut attrs = parsed.attributes;
    let err = attrs
        .next()
        .expect("Item MUST exist")
        .expect_err("Truncated attribute header MUST return Error::Malformed");

    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_1_truncated_attribute_value() {
    // RFC 7296, Section 3.15.1: Attribute value shorter than specified Length MUST yield Error::Malformed
    let mut body = Vec::new();
    body.extend_from_slice(&[cp::CFG_REPLY, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&cp::INTERNAL_IP4_ADDRESS.to_be_bytes());
    body.extend_from_slice(&10u16.to_be_bytes()); // Length 10
    body.extend_from_slice(&[1, 2, 3, 4, 5]); // Only 5 bytes provided

    let parsed = Cp::parse(&body).expect("Header parsing MUST succeed");
    let mut attrs = parsed.attributes;
    let err = attrs
        .next()
        .expect("Item MUST exist")
        .expect_err("Truncated attribute value MUST return Error::Malformed");

    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_write_empty_attributes() {
    // RFC 7296, Section 3.15: Write CP request with no attributes
    let mut buf = [0u8; 8];
    let len = cp::write(cp::CFG_REQUEST, &[], &mut buf).expect("Writing empty CP request MUST succeed");

    assert_eq!(len, 4);
    assert_eq!(&buf[..4], &[cp::CFG_REQUEST, 0x00, 0x00, 0x00]);
}

#[test]
fn rfc7296_sec3_15_write_request_attributes() {
    // RFC 7296, Section 3.15 & 3.15.1: Write CP request with zero-length attribute
    let attrs = [Attribute {
        kind: cp::INTERNAL_IP4_ADDRESS,
        value: &[],
    }];

    let mut buf = [0u8; 8];
    let len = cp::write(cp::CFG_REQUEST, &attrs, &mut buf).expect("Writing CP request attribute MUST succeed");

    assert_eq!(len, 8);
    assert_eq!(&buf[..4], &[cp::CFG_REQUEST, 0x00, 0x00, 0x00]);
    assert_eq!(&buf[4..6], &cp::INTERNAL_IP4_ADDRESS.to_be_bytes());
    assert_eq!(&buf[6..8], &0u16.to_be_bytes());
}

#[test]
fn rfc7296_sec3_15_write_reply_attributes() {
    // RFC 7296, Section 3.15 & 3.15.1: Write CP reply with IPv4 address and DNS attributes
    let ip_val = [192, 168, 1, 100];
    let dns_val = [8, 8, 8, 8];

    let attrs = [
        Attribute {
            kind: cp::INTERNAL_IP4_ADDRESS,
            value: &ip_val,
        },
        Attribute {
            kind: cp::INTERNAL_IP4_DNS,
            value: &dns_val,
        },
    ];

    let mut buf = [0u8; 20];
    let len = cp::write(cp::CFG_REPLY, &attrs, &mut buf).expect("Writing CP reply attributes MUST succeed");

    assert_eq!(len, 20); // 4 (header) + 8 (attr1) + 8 (attr2)
    assert_eq!(&buf[..4], &[cp::CFG_REPLY, 0x00, 0x00, 0x00]);
    assert_eq!(&buf[4..6], &cp::INTERNAL_IP4_ADDRESS.to_be_bytes());
    assert_eq!(&buf[6..8], &4u16.to_be_bytes());
    assert_eq!(&buf[8..12], &ip_val);
    assert_eq!(&buf[12..14], &cp::INTERNAL_IP4_DNS.to_be_bytes());
    assert_eq!(&buf[14..16], &4u16.to_be_bytes());
    assert_eq!(&buf[16..20], &dns_val);
}

#[test]
fn rfc7296_sec3_15_write_must_zero_reserved() {
    // RFC 7296, Section 3.15: "RESERVED (3 octets) - MUST be sent as zero"
    let mut buf = [0xFFu8; 8];
    let len = cp::write(cp::CFG_REQUEST, &[], &mut buf).expect("Writing CP request MUST succeed");

    assert_eq!(len, 4);
    assert_eq!(&buf[1..4], &[0x00, 0x00, 0x00], "RESERVED field MUST be zeroed on write");
}

#[test]
fn rfc7296_sec3_15_write_roundtrip() {
    // RFC 7296, Section 3.15: Roundtrip write and parse
    let ip_val = [10, 0, 0, 1];
    let orig_attrs = [Attribute {
        kind: cp::INTERNAL_IP4_ADDRESS,
        value: &ip_val,
    }];

    let mut buf = [0u8; 16];
    let len = cp::write(cp::CFG_REPLY, &orig_attrs, &mut buf).expect("Write MUST succeed");

    let parsed = Cp::parse(&buf[..len]).expect("Parse MUST succeed");
    assert_eq!(parsed.kind, cp::CFG_REPLY);

    let mut parsed_attrs = parsed.attributes;
    let attr = parsed_attrs
        .next()
        .expect("Attribute MUST exist")
        .expect("Attribute MUST be valid");

    assert_eq!(attr.kind, cp::INTERNAL_IP4_ADDRESS);
    assert_eq!(attr.value, &ip_val);
    assert!(parsed_attrs.next().is_none());
}

#[test]
fn rfc7296_sec3_15_1_write_attribute_kind_too_large() {
    // RFC 7296, Section 3.15.1: Attribute Type is 15 bits; kind > 0x7FFF MUST return Error::Malformed
    let invalid_attrs = [Attribute {
        kind: 0x8000,
        value: &[],
    }];

    let mut buf = [0u8; 16];
    let err = cp::write(cp::CFG_REQUEST, &invalid_attrs, &mut buf)
        .expect_err("Attribute kind > 0x7FFF MUST be rejected");

    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_15_write_buffer_too_small_header() {
    // RFC 7296, Section 3.15: Output buffer smaller than fixed header (4 octets) MUST return Error::BufferTooSmall
    let mut buf = [0u8; 3];
    let err = cp::write(cp::CFG_REQUEST, &[], &mut buf)
        .expect_err("Buffer smaller than 4 bytes MUST return BufferTooSmall");

    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_15_write_buffer_too_small_attribute() {
    // RFC 7296, Section 3.15: Output buffer smaller than required payload MUST return Error::BufferTooSmall
    let attrs = [Attribute {
        kind: cp::INTERNAL_IP4_ADDRESS,
        value: &[],
    }];

    let mut buf = [0u8; 7]; // Buffer size 7, required 8
    let err = cp::write(cp::CFG_REQUEST, &attrs, &mut buf)
        .expect_err("Buffer smaller than total attribute size MUST return BufferTooSmall");

    assert_eq!(err, Error::BufferTooSmall);
}