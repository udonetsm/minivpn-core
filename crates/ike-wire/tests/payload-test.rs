use ike_wire::{Error, Payloads, SK};

// RFC 7296, Section 3.2: Generic Payload Header and Payload Chain Rules
// "All IKE payloads begin with the same generic payload header."

#[test]
fn rfc7296_sec3_2_single_payload_parsing() {
    // RFC 7296, Section 3.2: Construct a valid SA payload (type 33), next = 0, length = 8 octets (4 header + 4 data)
    let mut body = [0u8; 8];
    body[0] = 0; // Next Payload: 0 (No next payload)
    body[1] = 0; // Critical: false (0x00)
    body[2..4].copy_from_slice(&8u16.to_be_bytes()); // Payload Length: 8
    body[4..8].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]); // Data

    let mut payloads = Payloads::parse(33, &body);
    let item = payloads.next().expect("Payload iterator MUST yield first item").expect("Parsing MUST succeed");

    assert_eq!(item.kind, 33);
    assert_eq!(item.next, 0);
    assert!(!item.critical);
    assert_eq!(item.data, &[0xaa, 0xbb, 0xcc, 0xdd]);

    assert!(payloads.next().is_none(), "Iterator MUST terminate after next = 0");
}

#[test]
fn rfc7296_sec3_2_payload_chain_parsing() {
    // RFC 7296, Section 3.2: Construct a payload chain: SA (33) -> KE (34) -> Nonce (40) -> 0
    let mut buf = Vec::new();

    // Payload 1: SA (33), Next = 34, Length = 6
    buf.extend_from_slice(&[34, 0x00, 0x00, 0x06, 0x11, 0x22]);

    // Payload 2: KE (34), Next = 40, Length = 7
    buf.extend_from_slice(&[40, 0x00, 0x00, 0x07, 0x33, 0x44, 0x55]);

    // Payload 3: Nonce (40), Next = 0, Length = 5
    buf.extend_from_slice(&[0, 0x00, 0x00, 0x05, 0x99]);

    let mut payloads = Payloads::parse(33, &buf);

    let p1 = payloads.next().unwrap().unwrap();
    assert_eq!(p1.kind, 33);
    assert_eq!(p1.next, 34);
    assert_eq!(p1.data, &[0x11, 0x22]);

    let p2 = payloads.next().unwrap().unwrap();
    assert_eq!(p2.kind, 34);
    assert_eq!(p2.next, 40);
    assert_eq!(p2.data, &[0x33, 0x44, 0x55]);

    let p3 = payloads.next().unwrap().unwrap();
    assert_eq!(p3.kind, 40);
    assert_eq!(p3.next, 0);
    assert_eq!(p3.data, &[0x99]);

    assert!(payloads.next().is_none());
}

#[test]
fn rfc7296_sec3_2_critical_bit_extraction() {
    // RFC 7296, Section 3.2: Critical bit is bit 7 (0x80) of second octet
    let mut body = [0u8; 6];
    body[0] = 0; // Next Payload: 0
    body[1] = 0x80; // Critical bit set (0x80)
    body[2..4].copy_from_slice(&6u16.to_be_bytes()); // Length: 6
    body[4..6].copy_from_slice(&[0x12, 0x34]);

    let mut payloads = Payloads::parse(33, &body);
    let item = payloads.next().unwrap().unwrap();

    assert!(item.critical, "Critical bit MUST be extracted as true when 0x80 is set");
}

#[test]
fn rfc7296_sec3_2_reserved_bits_ignored_on_receipt() {
    // RFC 7296, Section 3.2: Reserved bits (bits 6..0 of second octet) MUST be ignored on receipt
    let mut body = [0u8; 6];
    body[0] = 0;
    body[1] = 0x8F; // Critical bit set + reserved bits 3,2,1,0 set
    body[2..4].copy_from_slice(&6u16.to_be_bytes());
    body[4..6].copy_from_slice(&[0xaa, 0xbb]);

    let mut payloads = Payloads::parse(33, &body);
    let item = payloads.next().unwrap().unwrap();

    assert!(item.critical, "Critical bit MUST be extracted despite reserved bits being set");
    assert_eq!(item.data, &[0xaa, 0xbb]);
}

#[test]
fn rfc7296_sec2_5_unknown_non_critical_payload_skipped() {
    // RFC 7296, Section 2.5: Unknown non-critical payload MUST be skipped and iteration MUST continue
    let mut buf = Vec::new();

    // Payload 1: Unknown type 99, Critical = false (0x00), Next = 34, Length = 6
    buf.extend_from_slice(&[34, 0x00, 0x00, 0x06, 0x00, 0x00]);

    // Payload 2: KE (34), Critical = false, Next = 0, Length = 5
    buf.extend_from_slice(&[0, 0x00, 0x00, 0x05, 0x77]);

    let mut payloads = Payloads::parse(99, &buf);

    // Iteration MUST skip unknown non-critical payload 99 and yield KE (34)
    let p = payloads.next().unwrap().unwrap();
    assert_eq!(p.kind, 34);
    assert_eq!(p.next, 0);
    assert_eq!(p.data, &[0x77]);

    assert!(payloads.next().is_none());
}

#[test]
fn rfc7296_sec2_5_unknown_critical_payload_rejection() {
    // RFC 7296, Section 2.5: Unknown critical payload MUST return Error::UnsupportedCritical(kind)
    let mut body = [0u8; 6];
    body[0] = 0;
    body[1] = 0x80; // Critical = true
    body[2..4].copy_from_slice(&6u16.to_be_bytes());
    body[4..6].copy_from_slice(&[0x11, 0x22]);

    let mut payloads = Payloads::parse(99, &body);
    let err = payloads.next().unwrap().expect_err("Unknown critical payload MUST be rejected");

    assert_eq!(err, Error::UnsupportedCritical(99));
}

#[test]
fn rfc7296_sec3_14_sk_payload_ends_chain() {
    // RFC 7296, Section 3.14: Encrypted payload SK (46) ends outer payload chain
    let mut body = [0u8; 8];
    body[0] = 33; // First inner payload inside SK is SA (33)
    body[1] = 0x00;
    body[2..4].copy_from_slice(&8u16.to_be_bytes());
    body[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let mut payloads = Payloads::parse(SK, &body);

    let sk = payloads.next().unwrap().unwrap();
    assert_eq!(sk.kind, SK);
    assert_eq!(sk.next, 33);
    assert_eq!(sk.data, &[0xde, 0xad, 0xbe, 0xef]);

    // After SK, iteration MUST terminate
    assert!(payloads.next().is_none());
}

#[test]
fn rfc7296_sec3_2_truncated_payload_header_rejection() {
    // RFC 7296, Section 3.2: Payload header shorter than GENERIC_LEN (4 octets) MUST return Error::Malformed
    let truncated_body = [0u8; 3];
    let mut payloads = Payloads::parse(33, &truncated_body);

    let err = payloads.next().unwrap().expect_err("Truncated generic payload header MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_2_payload_length_smaller_than_header_len() {
    // RFC 7296, Section 3.2: Payload length field less than 4 MUST return Error::Malformed
    let mut body = [0u8; 6];
    body[0] = 0;
    body[1] = 0;
    body[2..4].copy_from_slice(&3u16.to_be_bytes()); // Length 3 (< 4)

    let mut payloads = Payloads::parse(33, &body);
    let err = payloads.next().unwrap().expect_err("Payload length < 4 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_2_payload_length_exceeds_buffer() {
    // RFC 7296, Section 3.2: Payload length exceeding available buffer size MUST return Error::Malformed
    let mut body = [0u8; 6];
    body[0] = 0;
    body[1] = 0;
    body[2..4].copy_from_slice(&50u16.to_be_bytes()); // Claims 50 octets, actual buffer is 6

    let mut payloads = Payloads::parse(33, &body);
    let err = payloads.next().unwrap().expect_err("Payload length exceeding buffer size MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_2_trailing_bytes_after_chain_end() {
    // RFC 7296, Section 3.2: Trailing octets after Next Payload = 0 MUST return Error::Malformed
    let mut buf = Vec::new();

    // Payload 1: SA (33), Next = 0, Length = 5
    buf.extend_from_slice(&[0, 0x00, 0x00, 0x05, 0xaa]);

    // Extra trailing unparsed garbage bytes after chain end
    buf.extend_from_slice(&[0xfe, 0xed]);

    let mut payloads = Payloads::parse(33, &buf);

    // First payload parses OK
    let p = payloads.next().unwrap().unwrap();
    assert_eq!(p.kind, 33);
    assert_eq!(p.next, 0);

    // Next call MUST return Error::Malformed because trailing unparsed octets exist
    let err = payloads.next().unwrap().expect_err("Trailing bytes after payload chain end MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_2_empty_body_zero_first_payload() {
    // RFC 7296, Section 3.2: If first payload is 0 and body is empty, iterator returns None
    let mut payloads = Payloads::parse(0, &[]);
    assert!(payloads.next().is_none());
}

#[test]
fn rfc7296_sec3_2_non_empty_body_zero_first_payload() {
    // RFC 7296, Section 3.2: If first payload is 0 but body is non-empty, iterator MUST return Error::Malformed
    let body = [1u8, 2, 3, 4];
    let mut payloads = Payloads::parse(0, &body);

    let err = payloads.next().unwrap().expect_err("Non-empty body with first payload 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}