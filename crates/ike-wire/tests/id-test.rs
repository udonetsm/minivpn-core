use ike_wire::{id, Error};

// RFC 7296, Section 3.5: Identification Payloads (IDi and IDr)
// "The Identification payloads, denoted IDi and IDr in this document, allow
// peers to assert an identity to one another."
//
// Payload format (RFC 7296, Section 3.5):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |   ID Type     |                 RESERVED                      |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                   Identification Data                         ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_5_payload_type_constants() {
    // RFC 7296, Section 3.5: "The payload types for the Identification payload are 35 for IDi and 36 for IDr."
    assert_eq!(id::PAYLOAD_I, 35);
    assert_eq!(id::PAYLOAD_R, 36);
}

#[test]
fn rfc7296_sec3_5_id_type_constants() {
    // RFC 7296, Section 3.5: Assigned Identification Types
    assert_eq!(id::ID_IPV4_ADDR, 1);
    assert_eq!(id::ID_FQDN, 2);
    assert_eq!(id::ID_RFC822_ADDR, 3);
    assert_eq!(id::ID_IPV6_ADDR, 5);
    assert_eq!(id::ID_DER_ASN1_DN, 9);
    assert_eq!(id::ID_KEY_ID, 11);
}

#[test]
fn rfc7296_sec3_5_valid_ipv4_id_parsing() {
    // RFC 7296, Section 3.5: ID_IPV4_ADDR (1) - "A single four (4) octet IPv4 address."
    // Fixed header (1 octet ID Type + 3 octets RESERVED) + 4 octets IPv4 address
    let mut body = [0u8; 8];
    body[0] = id::ID_IPV4_ADDR;
    body[1..4].copy_from_slice(&[0, 0, 0]); // RESERVED
    body[4..8].copy_from_slice(&[192, 168, 1, 1]);

    let parsed = id::Id::parse(&body).expect("Valid IPv4 ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_IPV4_ADDR);
    assert_eq!(parsed.data, &[192, 168, 1, 1]);
}

#[test]
fn rfc7296_sec3_5_valid_ipv6_id_parsing() {
    // RFC 7296, Section 3.5: ID_IPV6_ADDR (5) - "A single sixteen (16) octet IPv6 address."
    let mut body = Vec::with_capacity(4 + 16);
    body.extend_from_slice(&[id::ID_IPV6_ADDR, 0, 0, 0]);
    let ipv6_bytes = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    body.extend_from_slice(&ipv6_bytes);

    let parsed = id::Id::parse(&body).expect("Valid IPv6 ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_IPV6_ADDR);
    assert_eq!(parsed.data, &ipv6_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_fqdn_id_parsing() {
    // RFC 7296, Section 3.5: ID_FQDN (2) - "A fully-qualified domain name string. An example of an ID_FQDN is 'example.com'."
    let fqdn_str = b"example.com";
    let mut body = Vec::with_capacity(4 + fqdn_str.len());
    body.extend_from_slice(&[id::ID_FQDN, 0, 0, 0]);
    body.extend_from_slice(fqdn_str);

    let parsed = id::Id::parse(&body).expect("Valid FQDN ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_FQDN);
    assert_eq!(parsed.data, fqdn_str);
}

#[test]
fn rfc7296_sec3_5_valid_rfc822_id_parsing() {
    // RFC 7296, Section 3.5: ID_RFC822_ADDR (3) - "A fully-qualified RFC 822 email address string."
    let email_bytes = b"user@example.com";
    let mut body = Vec::with_capacity(4 + email_bytes.len());
    body.extend_from_slice(&[id::ID_RFC822_ADDR, 0, 0, 0]);
    body.extend_from_slice(email_bytes);

    let parsed = id::Id::parse(&body).expect("Valid RFC822 ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_RFC822_ADDR);
    assert_eq!(parsed.data, email_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_der_asn1_dn_id_parsing() {
    // RFC 7296, Section 3.5: ID_DER_ASN1_DN (9) - "The binary Distinguished Encoding Rules (DER) encoding of an ASN.1 X.500 Distinguished Name."
    let der_dn = [0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x02, 0x43, 0x41];
    let mut body = Vec::with_capacity(4 + der_dn.len());
    body.extend_from_slice(&[id::ID_DER_ASN1_DN, 0, 0, 0]);
    body.extend_from_slice(&der_dn);

    let parsed = id::Id::parse(&body).expect("Valid DER ASN1 DN ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_DER_ASN1_DN);
    assert_eq!(parsed.data, &der_dn);
}

#[test]
fn rfc7296_sec3_5_valid_key_id_parsing() {
    // RFC 7296, Section 3.5: ID_KEY_ID (11) - "An opaque octet stream"
    let key_id_bytes = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let mut body = Vec::with_capacity(4 + key_id_bytes.len());
    body.extend_from_slice(&[id::ID_KEY_ID, 0, 0, 0]);
    body.extend_from_slice(&key_id_bytes);

    let parsed = id::Id::parse(&body).expect("Valid KEY_ID payload MUST be parsed successfully");
    assert_eq!(parsed.kind, id::ID_KEY_ID);
    assert_eq!(parsed.data, &key_id_bytes);
}

#[test]
fn rfc7296_sec3_5_reserved_bytes_ignored_on_receipt() {
    // RFC 7296, Section 3.5: "RESERVED - MUST be sent as zero; MUST be ignored on receipt."
    // Non-zero RESERVED bytes (e.g. 0xFF, 0xAA, 0x55) MUST NOT cause parsing failure.
    let mut body = [0u8; 8];
    body[0] = id::ID_IPV4_ADDR;
    body[1..4].copy_from_slice(&[0xFF, 0xAA, 0x55]); // Dirty RESERVED field
    body[4..8].copy_from_slice(&[10, 0, 0, 1]);

    let parsed = id::Id::parse(&body).expect("Non-zero RESERVED bytes MUST be ignored on receipt");
    assert_eq!(parsed.kind, id::ID_IPV4_ADDR);
    assert_eq!(parsed.data, &[10, 0, 0, 1]);
}

#[test]
fn rfc7296_sec3_5_empty_body_rejection() {
    // RFC 7296, Section 3.5: Empty ID payload body MUST be rejected.
    let empty = [];
    let err = id::Id::parse(&empty).expect_err("Empty ID body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_truncated_header_1_byte() {
    // RFC 7296, Section 3.5: Body shorter than 4-octet fixed header MUST be rejected.
    let body = [id::ID_IPV4_ADDR];
    let err = id::Id::parse(&body).expect_err("1-byte truncated ID body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_truncated_header_2_bytes() {
    // RFC 7296, Section 3.5: Body with 2 octets MUST be rejected.
    let body = [id::ID_IPV4_ADDR, 0x00];
    let err = id::Id::parse(&body).expect_err("2-byte truncated ID body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_truncated_header_3_bytes() {
    // RFC 7296, Section 3.5: Body with 3 octets MUST be rejected.
    let body = [id::ID_IPV4_ADDR, 0x00, 0x00];
    let err = id::Id::parse(&body).expect_err("3-byte truncated ID body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_exact_4_bytes_no_data_rejection() {
    // RFC 7296, Section 3.5: ID payload containing only the 4-octet fixed header with 0 octets Identification Data MUST be rejected.
    let body = [id::ID_IPV4_ADDR, 0x00, 0x00, 0x00];
    let err = id::Id::parse(&body).expect_err("ID payload body with 0 octets Identification Data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_ipv4_wrong_length_3_bytes() {
    // RFC 7296, Section 3.5: ID_IPV4_ADDR requires exactly 4 octets. 3 octets MUST be rejected.
    let body = [id::ID_IPV4_ADDR, 0, 0, 0, 192, 168, 1];
    let err = id::Id::parse(&body).expect_err("IPv4 ID with 3 octets data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_ipv4_wrong_length_5_bytes() {
    // RFC 7296, Section 3.5: ID_IPV4_ADDR requires exactly 4 octets. 5 octets MUST be rejected.
    let body = [id::ID_IPV4_ADDR, 0, 0, 0, 192, 168, 1, 1, 1];
    let err = id::Id::parse(&body).expect_err("IPv4 ID with 5 octets data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_ipv6_wrong_length_15_bytes() {
    // RFC 7296, Section 3.5: ID_IPV6_ADDR requires exactly 16 octets. 15 octets MUST be rejected.
    let mut body = Vec::with_capacity(4 + 15);
    body.extend_from_slice(&[id::ID_IPV6_ADDR, 0, 0, 0]);
    body.extend_from_slice(&[0x20; 15]);

    let err = id::Id::parse(&body).expect_err("IPv6 ID with 15 octets data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_ipv6_wrong_length_17_bytes() {
    // RFC 7296, Section 3.5: ID_IPV6_ADDR requires exactly 16 octets. 17 octets MUST be rejected.
    let mut body = Vec::with_capacity(4 + 17);
    body.extend_from_slice(&[id::ID_IPV6_ADDR, 0, 0, 0]);
    body.extend_from_slice(&[0x20; 17]);

    let err = id::Id::parse(&body).expect_err("IPv6 ID with 17 octets data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_fqdn_null_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_FQDN ... The string MUST NOT contain any terminators (e.g., NULL, CR, etc.)."
    // An FQDN string containing a NUL terminator (\0) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_FQDN, 0, 0, 0]);
    body.extend_from_slice(b"example.com\0");

    let err = id::Id::parse(&body).expect_err("FQDN containing a NUL terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_fqdn_cr_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_FQDN ... The string MUST NOT contain any terminators (e.g., NULL, CR, etc.)."
    // An FQDN string containing a CR terminator (\r) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_FQDN, 0, 0, 0]);
    body.extend_from_slice(b"example.com\r");

    let err = id::Id::parse(&body).expect_err("FQDN containing a CR terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_fqdn_lf_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_FQDN ... The string MUST NOT contain any terminators (e.g., NULL, CR, etc.)."
    // An FQDN string containing an LF terminator (\n) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_FQDN, 0, 0, 0]);
    body.extend_from_slice(b"example.com\n");

    let err = id::Id::parse(&body).expect_err("FQDN containing an LF terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_rfc822_null_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_RFC822_ADDR ... The string MUST NOT contain any terminators."
    // An RFC 822 email address string containing a NUL terminator (\0) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_RFC822_ADDR, 0, 0, 0]);
    body.extend_from_slice(b"user@example.com\0");

    let err = id::Id::parse(&body).expect_err("RFC822 address containing a NUL terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_rfc822_cr_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_RFC822_ADDR ... The string MUST NOT contain any terminators."
    // An RFC 822 email address string containing a CR terminator (\r) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_RFC822_ADDR, 0, 0, 0]);
    body.extend_from_slice(b"user@example.com\r");

    let err = id::Id::parse(&body).expect_err("RFC822 address containing a CR terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_rfc822_lf_terminator_rejection() {
    // RFC 7296, Section 3.5: "ID_RFC822_ADDR ... The string MUST NOT contain any terminators."
    // An RFC 822 email address string containing an LF terminator (\n) MUST be rejected with Error::Malformed.
    let mut body = Vec::new();
    body.extend_from_slice(&[id::ID_RFC822_ADDR, 0, 0, 0]);
    body.extend_from_slice(b"user@example.com\n");

    let err = id::Id::parse(&body).expect_err("RFC822 address containing an LF terminator MUST be rejected per RFC 7296 Section 3.5");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_valid_ipv4_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid IPv4 ID payload body
    let ip_bytes = [192, 168, 1, 1];
    let id_obj = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &ip_bytes,
    };

    let mut buf = [0u8; 16];
    let len = id_obj.write(&mut buf).expect("Writing valid IPv4 ID payload MUST succeed");

    assert_eq!(len, 4 + ip_bytes.len());
    assert_eq!(&buf[..4], &[id::ID_IPV4_ADDR, 0, 0, 0]);
    assert_eq!(&buf[4..len], &ip_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_ipv6_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid IPv6 ID payload body
    let ipv6_bytes = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let id_obj = id::Id {
        kind: id::ID_IPV6_ADDR,
        data: &ipv6_bytes,
    };

    let mut buf = [0u8; 32];
    let len = id_obj.write(&mut buf).expect("Writing valid IPv6 ID payload MUST succeed");

    assert_eq!(len, 4 + ipv6_bytes.len());
    assert_eq!(&buf[..4], &[id::ID_IPV6_ADDR, 0, 0, 0]);
    assert_eq!(&buf[4..len], &ipv6_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_fqdn_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid FQDN ID payload body
    let fqdn_bytes = b"example.com";
    let id_obj = id::Id {
        kind: id::ID_FQDN,
        data: fqdn_bytes,
    };

    let mut buf = [0u8; 32];
    let len = id_obj.write(&mut buf).expect("Writing valid FQDN ID payload MUST succeed");

    assert_eq!(len, 4 + fqdn_bytes.len());
    assert_eq!(&buf[..4], &[id::ID_FQDN, 0, 0, 0]);
    assert_eq!(&buf[4..len], fqdn_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_rfc822_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid RFC 822 email address ID payload body
    let email_bytes = b"user@example.com";
    let id_obj = id::Id {
        kind: id::ID_RFC822_ADDR,
        data: email_bytes,
    };

    let mut buf = [0u8; 32];
    let len = id_obj.write(&mut buf).expect("Writing valid RFC822 ID payload MUST succeed");

    assert_eq!(len, 4 + email_bytes.len());
    assert_eq!(&buf[..4], &[id::ID_RFC822_ADDR, 0, 0, 0]);
    assert_eq!(&buf[4..len], email_bytes);
}

#[test]
fn rfc7296_sec3_5_valid_der_asn1_dn_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid DER ASN1 DN ID payload body
    let der_dn = [0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03];
    let id_obj = id::Id {
        kind: id::ID_DER_ASN1_DN,
        data: &der_dn,
    };

    let mut buf = [0u8; 16];
    let len = id_obj.write(&mut buf).expect("Writing valid DER ASN1 DN ID payload MUST succeed");

    assert_eq!(len, 4 + der_dn.len());
    assert_eq!(&buf[..4], &[id::ID_DER_ASN1_DN, 0, 0, 0]);
    assert_eq!(&buf[4..len], &der_dn);
}

#[test]
fn rfc7296_sec3_5_valid_key_id_write() {
    // RFC 7296, Section 3.5: Serialization of valid KEY_ID payload body
    let key_id_bytes = [0x01, 0x02, 0x03, 0x04];
    let id_obj = id::Id {
        kind: id::ID_KEY_ID,
        data: &key_id_bytes,
    };

    let mut buf = [0u8; 16];
    let len = id_obj.write(&mut buf).expect("Writing valid KEY_ID payload MUST succeed");

    assert_eq!(len, 4 + key_id_bytes.len());
    assert_eq!(&buf[..4], &[id::ID_KEY_ID, 0, 0, 0]);
    assert_eq!(&buf[4..len], &key_id_bytes);
}

#[test]
fn rfc7296_sec3_5_write_zeroes_reserved_bytes() {
    // RFC 7296, Section 3.5: "RESERVED - MUST be sent as zero"
    // Pre-fill buffer with dirty bytes (0xFF) to ensure write zeroes out RESERVED octets 1..4.
    let ip_bytes = [10, 0, 0, 1];
    let id_obj = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &ip_bytes,
    };

    let mut buf = [0xFFu8; 16];
    let len = id_obj.write(&mut buf).expect("Writing ID payload MUST succeed");

    assert_eq!(len, 8);
    assert_eq!(&buf[1..4], &[0, 0, 0], "RESERVED octets MUST be written as zero");
}

#[test]
fn rfc7296_sec3_5_write_empty_data_rejection() {
    // RFC 7296, Section 3.5: ID payload with empty data MUST NOT be written.
    let id_obj = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = id_obj.write(&mut buf).expect_err("Writing ID payload with empty data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_ipv4_wrong_length() {
    // RFC 7296, Section 3.5: ID_IPV4_ADDR requires 4 octets. Writing with 3 octets MUST fail.
    let id_obj = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &[1, 2, 3],
    };

    let mut buf = [0u8; 16];
    let err = id_obj.write(&mut buf).expect_err("Writing IPv4 ID with 3 octets data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_ipv6_wrong_length() {
    // RFC 7296, Section 3.5: ID_IPV6_ADDR requires 16 octets. Writing with 15 octets MUST fail.
    let id_obj = id::Id {
        kind: id::ID_IPV6_ADDR,
        data: &[0u8; 15],
    };

    let mut buf = [0u8; 32];
    let err = id_obj.write(&mut buf).expect_err("Writing IPv6 ID with 15 octets data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_fqdn_null_terminator_rejection() {
    // RFC 7296, Section 3.5: FQDN containing NUL (\0) terminator MUST NOT be written.
    let id_obj = id::Id {
        kind: id::ID_FQDN,
        data: b"example.com\0",
    };

    let mut buf = [0u8; 32];
    let err = id_obj.write(&mut buf).expect_err("Writing FQDN containing NUL terminator MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_fqdn_cr_terminator_rejection() {
    // RFC 7296, Section 3.5: FQDN containing CR (\r) terminator MUST NOT be written.
    let id_obj = id::Id {
        kind: id::ID_FQDN,
        data: b"example.com\r",
    };

    let mut buf = [0u8; 32];
    let err = id_obj.write(&mut buf).expect_err("Writing FQDN containing CR terminator MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_fqdn_lf_terminator_rejection() {
    // RFC 7296, Section 3.5: FQDN containing LF (\n) terminator MUST NOT be written.
    let id_obj = id::Id {
        kind: id::ID_FQDN,
        data: b"example.com\n",
    };

    let mut buf = [0u8; 32];
    let err = id_obj.write(&mut buf).expect_err("Writing FQDN containing LF terminator MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_rfc822_null_terminator_rejection() {
    // RFC 7296, Section 3.5: RFC 822 address containing NUL (\0) terminator MUST NOT be written.
    let id_obj = id::Id {
        kind: id::ID_RFC822_ADDR,
        data: b"user@example.com\0",
    };

    let mut buf = [0u8; 32];
    let err = id_obj.write(&mut buf).expect_err("Writing RFC822 address containing NUL terminator MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_5_write_buffer_too_small() {
    // RFC 7296, Section 3.5: Buffer smaller than required size MUST return BufferTooSmall.
    let ip_bytes = [192, 168, 1, 1];
    let id_obj = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &ip_bytes,
    };

    let mut buf = [0u8; 7]; // Needs 4 + 4 = 8 bytes, only 7 provided
    let err = id_obj.write(&mut buf).expect_err("Writing to a small buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_ipv4() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for IPv4 ID
    let ip_bytes = [172, 16, 0, 1];
    let orig_id = id::Id {
        kind: id::ID_IPV4_ADDR,
        data: &ip_bytes,
    };

    let mut buf = [0u8; 32];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_ipv6() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for IPv6 ID
    let ipv6_bytes = [
        0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let orig_id = id::Id {
        kind: id::ID_IPV6_ADDR,
        data: &ipv6_bytes,
    };

    let mut buf = [0u8; 32];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_fqdn() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for FQDN ID
    let orig_id = id::Id {
        kind: id::ID_FQDN,
        data: b"subdomain.example.org",
    };

    let mut buf = [0u8; 64];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_rfc822() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for RFC 822 email address ID
    let orig_id = id::Id {
        kind: id::ID_RFC822_ADDR,
        data: b"admin@subdomain.example.org",
    };

    let mut buf = [0u8; 64];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_der_asn1_dn() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for DER ASN1 DN ID
    let der_dn = [0x30, 0x0d, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x06, 0x53, 0x65, 0x72, 0x76, 0x65, 0x72];
    let orig_id = id::Id {
        kind: id::ID_DER_ASN1_DN,
        data: &der_dn,
    };

    let mut buf = [0u8; 64];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}

#[test]
fn rfc7296_sec3_5_write_and_parse_roundtrip_key_id() {
    // RFC 7296, Section 3.5: Write and parse roundtrip test for KEY_ID
    let key_id_bytes = [0xDE, 0xAD, 0xBE, 0xEF];
    let orig_id = id::Id {
        kind: id::ID_KEY_ID,
        data: &key_id_bytes,
    };

    let mut buf = [0u8; 32];
    let len = orig_id.write(&mut buf).expect("Write MUST succeed");

    let parsed_id = id::Id::parse(&buf[..len]).expect("Parse written buffer MUST succeed");
    assert_eq!(parsed_id.kind, orig_id.kind);
    assert_eq!(parsed_id.data, orig_id.data);
}