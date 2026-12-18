use ike_wire::{nonce, Error};

// RFC 7296, Section 3.9: Nonce Payload
// "The Nonce Payload, denoted Ni and Nr in this document for the initiator's and
// responder's nonce, respectively, contains random data used to guarantee liveness
// during an exchange and protect against replay attacks."
//
// Payload format (RFC 7296, Section 3.9):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                          Nonce Data                           ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// "The length of Nonce Data MUST be between 16 and 256 octets, inclusive."

#[test]
fn rfc7296_sec3_2_nonce_payload_constant() {
    // RFC 7296, Section 3.2 & Section 3.9: Nonce Payload type is 40
    assert_eq!(nonce::PAYLOAD, 40);
}

#[test]
fn rfc7296_sec3_9_valid_nonce_min_length() {
    // RFC 7296, Section 3.9: Minimum allowed length of Nonce Data is 16 octets.
    let nonce_data = [0x01u8; 16];
    let result = nonce::parse(&nonce_data).expect("16-octet nonce body MUST be accepted per RFC 7296 Section 3.9");
    assert_eq!(result, &nonce_data);
}

#[test]
fn rfc7296_sec3_9_valid_nonce_max_length() {
    // RFC 7296, Section 3.9: Maximum allowed length of Nonce Data is 256 octets.
    let nonce_data = [0xAAu8; 256];
    let result = nonce::parse(&nonce_data).expect("256-octet nonce body MUST be accepted per RFC 7296 Section 3.9");
    assert_eq!(result, &nonce_data);
}

#[test]
fn rfc7296_sec3_9_valid_nonce_typical_lengths() {
    // RFC 7296, Section 3.9: Nonce Data between 16 and 256 octets (e.g. 32, 64, 128) MUST be accepted.
    for &len in &[32, 64, 128] {
        let nonce_data = vec![0x42u8; len];
        let result = nonce::parse(&nonce_data).expect("Valid nonce length MUST be accepted per RFC 7296 Section 3.9");
        assert_eq!(result, &nonce_data[..]);
    }
}

#[test]
fn rfc7296_sec3_9_empty_nonce_rejection() {
    // RFC 7296, Section 3.9: Nonce Data length MUST be between 16 and 256 octets, inclusive.
    // Empty body (0 octets) MUST be rejected with Error::Malformed.
    let empty = [];
    let err = nonce::parse(&empty).expect_err("Empty nonce body MUST be rejected per RFC 7296 Section 3.9");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_9_nonce_short_1_byte_rejection() {
    // RFC 7296, Section 3.9: Nonce Data length MUST be between 16 and 256 octets, inclusive.
    // 1-octet nonce body MUST be rejected with Error::Malformed.
    let short = [0x01u8; 1];
    let err = nonce::parse(&short).expect_err("1-octet nonce body MUST be rejected per RFC 7296 Section 3.9");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_9_nonce_below_min_length_15_bytes_rejection() {
    // RFC 7296, Section 3.9: Nonce Data length MUST be between 16 and 256 octets, inclusive.
    // 15-octet nonce body (just below minimum of 16) MUST be rejected with Error::Malformed.
    let short = [0x55u8; 15];
    let err = nonce::parse(&short).expect_err("15-octet nonce body MUST be rejected per RFC 7296 Section 3.9");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_9_nonce_above_max_length_257_bytes_rejection() {
    // RFC 7296, Section 3.9: Nonce Data length MUST be between 16 and 256 octets, inclusive.
    // 257-octet nonce body (just above maximum of 256) MUST be rejected with Error::Malformed.
    let long_nonce = [0x77u8; 257];
    let err = nonce::parse(&long_nonce).expect_err("257-octet nonce body MUST be rejected per RFC 7296 Section 3.9");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_9_nonce_far_above_max_length_300_bytes_rejection() {
    // RFC 7296, Section 3.9: Nonce Data length MUST be between 16 and 256 octets, inclusive.
    // 300-octet nonce body MUST be rejected with Error::Malformed.
    let long_nonce = [0x88u8; 300];
    let err = nonce::parse(&long_nonce).expect_err("300-octet nonce body MUST be rejected per RFC 7296 Section 3.9");
    assert_eq!(err, Error::Malformed);
}