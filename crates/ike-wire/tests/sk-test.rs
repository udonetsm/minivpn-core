use ike_wire::{Error, Sk, SK};

// RFC 7296, Section 3.14: Encrypted Payload (SK)
// "The Encrypted Payload contains other payloads in encrypted form.
// The Encrypted Payload MUST be the last payload in a message."
//
// Payload format (RFC 7296, Section 3.14):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                     Initialization Vector                     |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                    Encrypted IKE Payloads                     ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |               Padding         | Pad Length    |               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                                                               |
// ~                    Integrity Checksum Data                    ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

#[test]
fn rfc7296_sec3_14_sk_payload_constant() {
    // RFC 7296, Section 3.2 & Section 3.14: Encrypted Payload type (SK) is 46
    assert_eq!(SK, 46);
}

#[test]
fn rfc7296_sec3_14_valid_sk_parsing_cbc() {
    // RFC 7296, Section 3.14: Parse valid IKE message containing an SK payload with CBC (iv_len = 16, icv_len = 12)
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // Initiator SPI
    header[16] = SK; // Next Payload: SK (46)
    header[17] = 0x20; // Version 2.0
    header[18] = 34; // Exchange Type: IKE_SA_INIT

    let iv_len = 16;
    let data_len = 32; // Encrypted data + padding + pad_len
    let icv_len = 12;
    let sk_payload_len = 4 + iv_len + data_len + icv_len; // 4 + 16 + 32 + 12 = 64
    let total_msg_len = 28 + sk_payload_len; // 92 bytes

    header[24..28].copy_from_slice(&(total_msg_len as u32).to_be_bytes());
    msg.extend_from_slice(&header);

    // SK generic payload header: Next Payload = 33 (SA), Critical = 0, Length = 64
    msg.push(33); // First inner payload is SA (33)
    msg.push(0x00); // Flags
    msg.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());

    // Payload body: IV (16) + Encrypted Data (32) + ICV (12)
    msg.extend_from_slice(&[0xAAu8; 16]); // IV
    msg.extend_from_slice(&[0xBBu8; 32]); // Encrypted Data + Pad + PadLen
    msg.extend_from_slice(&[0xCCu8; 12]); // ICV

    let parsed = Sk::parse(&msg, iv_len, icv_len).expect("Valid SK payload parsing MUST succeed per RFC 7296 Section 3.14");

    assert_eq!(parsed.first, 33);
    assert_eq!(parsed.iv, 32..48); // Header (28) + Generic SK Header (4) = 32 offset
    assert_eq!(parsed.data, 48..80); // 32 + 16 = 48..80
    assert_eq!(parsed.icv, 80..92); // 80 + 12 = 92
}

#[test]
fn rfc7296_sec3_14_valid_sk_parsing_gcm() {
    // RFC 5282, Section 3 & RFC 7296, Section 3.14: Parse SK payload with AEAD/GCM (iv_len = 8, icv_len = 16)
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    header[16] = SK;
    header[17] = 0x20;

    let iv_len = 8;
    let data_len = 20;
    let icv_len = 16;
    let sk_payload_len = 4 + iv_len + data_len + icv_len; // 4 + 8 + 20 + 16 = 48
    let total_len = 28 + sk_payload_len; // 76

    header[24..28].copy_from_slice(&(total_len as u32).to_be_bytes());
    msg.extend_from_slice(&header);

    msg.push(34); // First inner payload is KE (34)
    msg.push(0x00);
    msg.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());

    msg.extend_from_slice(&[0x11u8; 8]); // IV
    msg.extend_from_slice(&[0x22u8; 20]); // Data
    msg.extend_from_slice(&[0x33u8; 16]); // ICV

    let parsed = Sk::parse(&msg, iv_len, icv_len).expect("Valid GCM SK payload parsing MUST succeed per RFC 5282 Section 3");

    assert_eq!(parsed.first, 34);
    assert_eq!(parsed.iv, 32..40);
    assert_eq!(parsed.data, 40..60);
    assert_eq!(parsed.icv, 60..76);
}

#[test]
fn rfc7296_sec3_14_sk_chain_with_preceding_payload() {
    // RFC 7296, Section 3.14: Message with SA payload (33) followed by SK payload (46)
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1; 8]);
    header[16] = 33; // Header next payload = SA (33)
    header[17] = 0x20;

    let sa_payload_len = 8;
    let iv_len = 16;
    let data_len = 16;
    let icv_len = 12;
    let sk_payload_len = 4 + iv_len + data_len + icv_len; // 44
    let total_len = 28 + sa_payload_len + sk_payload_len; // 80

    header[24..28].copy_from_slice(&(total_len as u32).to_be_bytes());
    msg.extend_from_slice(&header);

    // Payload 1: SA (33), Next = SK (46), Length = 8
    msg.push(SK);
    msg.push(0x00);
    msg.extend_from_slice(&8u16.to_be_bytes());
    msg.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);

    // Payload 2: SK (46), Next = 34 (KE), Length = 44
    msg.push(34); // Inner first payload
    msg.push(0x00);
    msg.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());
    msg.extend_from_slice(&[0xA1u8; 16]); // IV
    msg.extend_from_slice(&[0xB2u8; 16]); // Data
    msg.extend_from_slice(&[0xC3u8; 12]); // ICV

    let parsed = Sk::parse(&msg, iv_len, icv_len).expect("SK payload after SA payload MUST be parsed successfully");

    assert_eq!(parsed.first, 34);
    assert_eq!(parsed.iv, 40..56); // 28 (HDR) + 8 (SA) + 4 (SK header) = 40
    assert_eq!(parsed.data, 56..72);
    assert_eq!(parsed.icv, 72..84);
}

#[test]
fn rfc7296_sec3_14_missing_sk_payload_rejection() {
    // RFC 7296, Section 3.14: Parsing SK when message contains no SK payload MUST return Error::Malformed
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1; 8]);
    header[16] = 33; // SA payload
    header[17] = 0x20;
    header[24..28].copy_from_slice(&36u32.to_be_bytes());
    msg.extend_from_slice(&header);

    // Only SA payload, Next = 0
    msg.push(0);
    msg.push(0);
    msg.extend_from_slice(&8u16.to_be_bytes());
    msg.extend_from_slice(&[1, 2, 3, 4]);

    let err = Sk::parse(&msg, 16, 12).expect_err("Missing SK payload MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_sk_body_zero_data_rejection() {
    // RFC 7296, Section 3.14: SK body containing only IV and ICV without data/padding MUST return Error::Malformed
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1; 8]);
    header[16] = SK;
    header[17] = 0x20;

    let iv_len = 16;
    let icv_len = 12;
    let sk_payload_len = 4 + iv_len + icv_len; // 32 (0 data)
    let total_len = 28 + sk_payload_len;

    header[24..28].copy_from_slice(&(total_len as u32).to_be_bytes());
    msg.extend_from_slice(&header);

    msg.push(33);
    msg.push(0);
    msg.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());
    msg.extend_from_slice(&[0x11u8; 16]); // IV only
    msg.extend_from_slice(&[0x22u8; 12]); // ICV only, no data octets!

    let err = Sk::parse(&msg, iv_len, icv_len).expect_err("SK payload with zero data octets MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_sk_body_too_short_rejection() {
    // RFC 7296, Section 3.14: SK body shorter than iv_len + icv_len MUST return Error::Malformed
    let mut msg = Vec::new();
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(&[1; 8]);
    header[16] = SK;
    header[17] = 0x20;

    let sk_payload_len = 4 + 10; // Truncated body (10 octets < 16 + 12)
    let total_len = 28 + sk_payload_len;

    header[24..28].copy_from_slice(&(total_len as u32).to_be_bytes());
    msg.extend_from_slice(&header);

    msg.push(33);
    msg.push(0);
    msg.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());
    msg.extend_from_slice(&[0x11u8; 10]);

    let err = Sk::parse(&msg, 16, 12).expect_err("Truncated SK body MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_truncated_header_rejection() {
    // RFC 7296, Section 3.1: Message shorter than IKE header (28 octets) MUST return Error::Malformed
    let short_msg = [0u8; 20];
    let err = Sk::parse(&short_msg, 16, 12).expect_err("Truncated IKE message header MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}