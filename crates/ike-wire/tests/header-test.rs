use ike_wire::{Error, Header, HEADER_LEN};

// RFC 7296, Section 3.1: The IKE Header Format and Parsing Rules
// "Each IKE message begins with the IKE header, denoted HDR in this document."

#[test]
fn rfc7296_sec3_1_valid_header_parsing() {
    // RFC 7296, Section 3.1: Construct a valid 28-octet IKE header with non-zero Initiator SPI, Major Version 2, Minor Version 0
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]); // Initiator SPI (MUST NOT be zero)
    msg[8..16].copy_from_slice(&[0x00; 8]); // Responder SPI (0 for initial exchange)
    msg[16] = 33; // Next Payload: SA (33)
    msg[17] = 0x20; // Major Version 2, Minor Version 0
    msg[18] = 34; // Exchange Type: IKE_SA_INIT (34)
    msg[19] = 0x08; // Flags: Initiator bit set (0x08)
    msg[20..24].copy_from_slice(&0u32.to_be_bytes()); // Message ID: 0
    msg[24..28].copy_from_slice(&28u32.to_be_bytes()); // Total Length: 28

    let header = Header::parse(&msg).expect("Valid IKE header MUST be parsed successfully");
    assert_eq!(header.spi_i, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    assert_eq!(header.spi_r, [0x00; 8]);
    assert_eq!(header.next_payload, 33);
    assert_eq!(header.exchange_type, 34);
    assert_eq!(header.flags, 0x08);
    assert_eq!(header.message_id, 0);
}

#[test]
fn rfc7296_sec3_1_zero_initiator_spi_rejection() {
    // RFC 7296, Section 3.1: "Initiator's SPI (8 octets) - A value chosen by the initiator... This value MUST NOT be zero."
    // Negative test: Initiator SPI = 0 is explicitly forbidden by RFC 7296 Sec 3.1. Parsing MUST fail.
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[0x00; 8]); // Initiator SPI = 0 (Forbidden by RFC 7296)
    msg[8..16].copy_from_slice(&[0x01; 8]);
    msg[17] = 0x20; // Major Version 2
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let err = Header::parse(&msg).expect_err("An IKE message with zero Initiator SPI MUST be rejected per RFC 7296 Section 3.1");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_short_message_rejection() {
    // RFC 7296, Section 3.1: Fixed header length is 28 octets. Datagrams < 28 octets MUST be rejected.
    let short_msg = [0u8; 27];
    let err = Header::parse(&short_msg).expect_err("Datagram shorter than 28 octets MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_empty_message_rejection() {
    // RFC 7296, Section 3.1: Empty message MUST be rejected.
    let empty_msg = [];
    let err = Header::parse(&empty_msg).expect_err("Empty message MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_unsupported_major_version_v1() {
    // RFC 7296, Section 3.1 & 2.5: Major Version MUST be 2. Major Version 1 MUST be rejected with Error::Version(1).
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x10; // Major Version 1
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let err = Header::parse(&msg).expect_err("Major Version 1 MUST be rejected with Error::Version(1)");
    assert_eq!(err, Error::Version(1));
}

#[test]
fn rfc7296_sec3_1_unsupported_major_version_v3() {
    // RFC 7296, Section 3.1 & 2.5: Major Version MUST be 2. Major Version 3 MUST be rejected with Error::Version(3).
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x30; // Major Version 3
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let err = Header::parse(&msg).expect_err("Major Version 3 MUST be rejected with Error::Version(3)");
    assert_eq!(err, Error::Version(3));
}

#[test]
fn rfc7296_sec3_1_unsupported_major_version_v0() {
    // RFC 7296, Section 3.1 & 2.5: Major Version 0 MUST be rejected with Error::Version(0).
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x00; // Major Version 0
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let err = Header::parse(&msg).expect_err("Major Version 0 MUST be rejected with Error::Version(0)");
    assert_eq!(err, Error::Version(0));
}

#[test]
fn rfc7296_sec3_1_minor_version_ignored() {
    // RFC 7296, Section 3.1: "They MUST ignore the minor version number of received messages."
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x2f; // Major Version 2, Minor Version 15 (0x0F)
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let header = Header::parse(&msg).expect("Non-zero minor version MUST be ignored when Major Version is 2");
    assert_eq!(header.spi_i, [1; 8]);
}

#[test]
fn rfc7296_sec3_1_length_mismatch_greater() {
    // RFC 7296, Section 3.1: Length in header MUST equal actual total message octet count.
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x20;
    msg[24..28].copy_from_slice(&100u32.to_be_bytes()); // Claims 100 octets, buffer is 28

    let err = Header::parse(&msg).expect_err("Header Length greater than actual buffer length MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_length_mismatch_smaller() {
    // RFC 7296, Section 3.1: Length in header MUST equal actual total message octet count.
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x20;
    msg[24..28].copy_from_slice(&20u32.to_be_bytes()); // Claims 20 octets (< 28), buffer is 28

    let err = Header::parse(&msg).expect_err("Header Length smaller than actual buffer length MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_length_field_smaller_than_header_len() {
    // RFC 7296, Section 3.1: Header Length field less than HEADER_LEN (28) MUST be rejected.
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x20;
    msg[24..28].copy_from_slice(&10u32.to_be_bytes()); // Claims 10 octets

    let err = Header::parse(&msg).expect_err("Header Length less than 28 MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_reserved_flags_ignored_on_receipt() {
    // RFC 7296, Section 3.1: "'X' bits MUST be cleared when sending and MUST be ignored on receipt."
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x20;
    msg[19] = 0b11000111; // Reserved bits 7, 6, 2, 1, 0 set
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let header = Header::parse(&msg).expect("Reserved flag bits MUST be ignored on receipt");
    assert_eq!(header.flags, 0b11000111);
}

#[test]
fn rfc7296_sec3_1_header_len_constant() {
    // RFC 7296, Section 3.1: Fixed header length is 28 octets
    assert_eq!(HEADER_LEN, 28);
}

#[test]
fn rfc7296_sec2_2_message_id_parsing() {
    // RFC 7296, Section 2.2: Message ID is a 32-bit unsigned integer in network byte order
    let mut msg = [0u8; 28];
    msg[0..8].copy_from_slice(&[1; 8]);
    msg[17] = 0x20;
    msg[20..24].copy_from_slice(&0xDEADBEEFu32.to_be_bytes());
    msg[24..28].copy_from_slice(&28u32.to_be_bytes());

    let header = Header::parse(&msg).expect("Message ID MUST be parsed in big-endian network byte order");
    assert_eq!(header.message_id, 0xDEADBEEF);
}