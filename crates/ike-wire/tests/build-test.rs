use ike_wire::{Builder, Chain, Error, Header, SK};

// RFC 7296, Section 3.1: IKE Header Format
// RFC 7296, Section 3.2: Generic Payload Header
// RFC 7296, Section 3.14: Encrypted Payload (SK)

#[test]
fn rfc7296_sec3_1_build_ike_sa_init_message() {
    // RFC 7296, Section 3.1 & 3.2: Build unencrypted IKE_SA_INIT message (HDR + SA + KE + Nonce)
    let mut buf = [0u8; 128];
    let hdr = Header {
        spi_i: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        spi_r: [0u8; 8],
        next_payload: 0,
        exchange_type: 34, // IKE_SA_INIT
        flags: 0x08,       // Initiator bit set
        message_id: 0,
    };

    let sa_body = [0x11, 0x22, 0x33, 0x44];
    let ke_body = [0x55, 0x66, 0x77, 0x88, 0x99, 0xAA];
    let nonce_body = [0xBB, 0xCC, 0xDD, 0xEE];

    let mut builder = Builder::new(&mut buf, &hdr);
    builder.append(33, &sa_body).expect("SA payload MUST be added successfully");
    builder.append(34, &ke_body).expect("KE payload MUST be added successfully");
    builder.append(40, &nonce_body).expect("Nonce payload MUST be added successfully");

    let total_len = builder.finish().expect("Builder finish MUST return total message length");

    // Total length = 28 (HDR) + (4+4) (SA) + (4+6) (KE) + (4+4) (Nonce) = 54
    assert_eq!(total_len, 54);

    // Verify Header
    assert_eq!(&buf[0..8], &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    assert_eq!(buf[16], 33); // Header next payload points to SA (33)
    assert_eq!(buf[17], 0x20); // Major Version 2
    assert_eq!(buf[18], 34); // Exchange Type: IKE_SA_INIT
    assert_eq!(u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]), 54);

    // Verify Payload 1: SA (33)
    assert_eq!(buf[28], 34); // Next Payload -> KE (34)
    assert_eq!(u16::from_be_bytes([buf[30], buf[31]]), 8); // Length = 8
    assert_eq!(&buf[32..36], &sa_body);

    // Verify Payload 2: KE (34)
    assert_eq!(buf[36], 40); // Next Payload -> Nonce (40)
    assert_eq!(u16::from_be_bytes([buf[38], buf[39]]), 10); // Length = 10
    assert_eq!(&buf[40..46], &ke_body);

    // Verify Payload 3: Nonce (40)
    assert_eq!(buf[46], 0); // Next Payload -> 0 (Last payload)
    assert_eq!(u16::from_be_bytes([buf[48], buf[49]]), 8); // Length = 8
    assert_eq!(&buf[50..54], &nonce_body);
}

#[test]
fn rfc7296_sec3_14_build_encrypted_message_finish_sk() {
    // RFC 7296, Section 3.14: Build message ending in SK payload
    let mut buf = [0u8; 128];
    let hdr = Header {
        spi_i: [1; 8],
        spi_r: [2; 8],
        next_payload: 0,
        exchange_type: 35, // IKE_AUTH
        flags: 0x08,
        message_id: 1,
    };

    let iv_len = 16;
    let data_len = 32;
    let icv_len = 12;

    let builder = Builder::new(&mut buf, &hdr);
    let sk = builder
        .finish_sk(33, iv_len, data_len, icv_len)
        .expect("finish_sk MUST succeed");

    assert_eq!(sk.first, 33);
    assert_eq!(sk.iv, 32..48);     // 28 (HDR) + 4 (SK header) = 32
    assert_eq!(sk.data, 48..80);   // 32 + 16 = 48..80
    assert_eq!(sk.icv, 80..92);    // 48 + 32 = 80..92

    // Header Next Payload MUST be SK (46)
    assert_eq!(buf[16], SK);
    // Message total length = 28 + 4 + 16 + 32 + 12 = 92
    assert_eq!(u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]), 92);
    // SK Next Payload MUST be 33 (SA)
    assert_eq!(buf[28], 33);
    // SK Payload Length MUST be 4 + 16 + 32 + 12 = 64
    assert_eq!(u16::from_be_bytes([buf[30], buf[31]]), 64);
}

#[test]
fn rfc7296_sec3_14_build_inner_payload_chain() {
    // RFC 7296, Section 3.14 & 3.2: Build unencrypted payload chain to place inside SK body
    let mut buf = [0u8; 64];
    let mut chain = Chain::new(&mut buf);

    let id_body = [0x01, 0x00, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x01]; // IDi
    let auth_body = [0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB];           // AUTH

    chain.append(35, &id_body).expect("IDi payload added");
    chain.append(39, &auth_body).expect("AUTH payload added");

    let (first_type, chain_len) = chain.finish();

    assert_eq!(first_type, 35); // First payload in chain is IDi (35)
    assert_eq!(chain_len, (4 + 8) + (4 + 6)); // 12 + 10 = 22

    assert_eq!(buf[0], 39); // First payload's Next Payload points to AUTH (39)
    assert_eq!(buf[12], 0); // Second payload's Next Payload is 0
}

#[test]
fn rfc7296_sec3_2_builder_append_rejects_type_zero() {
    // RFC 7296, Section 3.2: Builder::append MUST reject payload type 0 with Error::Malformed
    let mut buf = [0u8; 64];
    let hdr = Header {
        spi_i: [1; 8],
        spi_r: [0; 8],
        next_payload: 0,
        exchange_type: 34,
        flags: 0x08,
        message_id: 0,
    };

    let mut builder = Builder::new(&mut buf, &hdr);
    let err = builder
        .append(0, &[1, 2, 3])
        .expect_err("Payload type 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_builder_append_rejects_type_sk() {
    // RFC 7296, Section 3.14: Builder::append MUST reject SK payload type (46) with Error::Malformed
    let mut buf = [0u8; 64];
    let hdr = Header {
        spi_i: [1; 8],
        spi_r: [0; 8],
        next_payload: 0,
        exchange_type: 34,
        flags: 0x08,
        message_id: 0,
    };

    let mut builder = Builder::new(&mut buf, &hdr);
    let err = builder
        .append(SK, &[1, 2, 3])
        .expect_err("Payload type SK in append MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_builder_finish_sk_zero_data_length() {
    // RFC 7296, Section 3.14: finish_sk with data_len == 0 MUST return Error::Malformed
    let mut buf = [0u8; 64];
    let hdr = Header {
        spi_i: [1; 8],
        spi_r: [0; 8],
        next_payload: 0,
        exchange_type: 34,
        flags: 0x08,
        message_id: 0,
    };

    let builder = Builder::new(&mut buf, &hdr);
    let err = builder
        .finish_sk(33, 16, 0, 12)
        .expect_err("finish_sk with data_len = 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_1_builder_finish_buffer_too_small() {
    // RFC 7296, Section 3.1: Output buffer too small to hold appended payload MUST return Error::BufferTooSmall
    let mut buf = [0u8; 30]; // Header requires 28, SA payload requires 4+4=8 -> 36 total required
    let hdr = Header {
        spi_i: [1; 8],
        spi_r: [0; 8],
        next_payload: 0,
        exchange_type: 34,
        flags: 0x08,
        message_id: 0,
    };

    let mut builder = Builder::new(&mut buf, &hdr);
    let err = builder
        .append(33, &[1, 2, 3, 4])
        .expect_err("Insufficient buffer space MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_2_chain_append_rejects_type_zero() {
    // RFC 7296, Section 3.2: Chain::append MUST reject payload type 0 with Error::Malformed
    let mut buf = [0u8; 64];
    let mut chain = Chain::new(&mut buf);
    let err = chain
        .append(0, &[1, 2, 3])
        .expect_err("Chain append with payload type 0 MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_14_chain_append_rejects_type_sk() {
    // RFC 7296, Section 3.14: Chain::append MUST reject payload type SK (46) with Error::Malformed
    let mut buf = [0u8; 64];
    let mut chain = Chain::new(&mut buf);
    let err = chain
        .append(SK, &[1, 2, 3])
        .expect_err("Chain append with payload type SK MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_2_chain_buffer_too_small() {
    // RFC 7296, Section 3.2: Chain::append on buffer too small MUST return Error::BufferTooSmall
    let mut buf = [0u8; 4];
    let mut chain = Chain::new(&mut buf);
    let err = chain
        .append(33, &[1, 2, 3, 4])
        .expect_err("Chain append with small buffer MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}
