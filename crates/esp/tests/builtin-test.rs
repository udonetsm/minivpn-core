//! Built-in transforms integration tests (RFC 4106, RFC 3602, RFC 4868, RFC 7296).
#![cfg(feature = "aes-gcm")]

use esp::{Builtin, Error, Inbound, KEYMAT_LEN, Open, Outbound, Seal};

const SPI: u32 = 0x1122_3344;
const KEYMAT: [u8; KEYMAT_LEN] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0xa1, 0xa2, 0xa3, 0xa4,
];

// RFC 4106 section 8.1: AES-128-GCM Outbound and Inbound SAs roundtrip test.
#[test]
fn rfc4106_8_1_aes128gcm_outbound_inbound_roundtrip() {
    let mut tx = Outbound::<Builtin>::aes128gcm(SPI, &KEYMAT).unwrap();
    let mut rx = Inbound::<Builtin>::aes128gcm(SPI, &KEYMAT).unwrap();

    let payload = b"Builtin AES-128-GCM integration test";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, payload);
}

// RFC 4106 section 8.1: AES-256-GCM via Builtin::new (32 octets key + 4 octets salt = 36 octets).
#[test]
fn rfc4106_8_1_aes256gcm_builtin_seal_open_roundtrip() {
    let keymat_256 = [0x7f; 36];
    let tx_transform = Builtin::new(20, 256, 0, &keymat_256).unwrap();
    let rx_transform = Builtin::new(20, 256, 0, &keymat_256).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"AES-256-GCM via Builtin";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(6, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 6);
    assert_eq!(opened.payload, payload);
}

// RFC 3602 section 5.3 & RFC 2404: AES-128-CBC with SHA1-96 via Builtin::new.
#[test]
#[cfg(feature = "aes-cbc")]
fn rfc3602_5_3_aes128cbc_builtin_seal_open_roundtrip() {
    // 16 octets AES key + 20 octets SHA1 auth key = 36 octets
    let keymat_cbc = [0x33; 36];
    let tx_transform = Builtin::new(12, 128, 2, &keymat_cbc).unwrap();
    let rx_transform = Builtin::new(12, 128, 2, &keymat_cbc).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"AES-128-CBC via Builtin";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, payload);
}

// RFC 4868 section 2.6: AES-256-CBC with SHA256-128 via Builtin::new.
#[test]
#[cfg(feature = "aes-cbc")]
fn rfc4868_2_6_aes256cbc_builtin_seal_open_roundtrip() {
    // 32 octets AES key + 32 octets SHA256 auth key = 64 octets
    let keymat_cbc256 = [0x55; 64];
    let tx_transform = Builtin::new(12, 256, 12, &keymat_cbc256).unwrap();
    let rx_transform = Builtin::new(12, 256, 12, &keymat_cbc256).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"AES-256-CBC with SHA256-128 via Builtin";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, payload);
}

// RFC 4106 section 8.1 & RFC 4303 section 3.4.4.2: Integrity failure detection.
#[test]
fn rfc4106_8_1_aes128gcm_integrity_failure() {
    let mut tx = Outbound::<Builtin>::aes128gcm(SPI, &KEYMAT).unwrap();
    let mut rx = Inbound::<Builtin>::aes128gcm(SPI, &KEYMAT).unwrap();

    let payload = b"authentic data";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    // Corrupt ICV
    packet[len - 1] ^= 0xff;

    assert_eq!(rx.open(&mut packet[..len]), Err(Error::Integrity));
}

// RFC 4106 section 8.1: Keying material length mismatch returns Error::KeyLength.
#[test]
fn rfc4106_8_1_aes128gcm_invalid_keymat_len() {
    let short_keymat = [0x00; 16]; // 20 required for AES-128-GCM
    assert_eq!(
        Builtin::new(20, 128, 0, &short_keymat).err(),
        Some(Error::KeyLength)
    );
}

// RFC 7296 section 3.3.2: Unsupported transform parameters return Error::Unsupported.
#[test]
fn rfc7296_3_3_2_builtin_unsupported_encr_transform() {
    let keymat = [0x00; 20];
    assert_eq!(
        Builtin::new(99, 128, 0, &keymat).err(),
        Some(Error::Unsupported)
    );
}

// RFC 4106 section 3.1: Explicit IV is generated uniquely per packet for Outbound SAs.
#[test]
fn rfc4106_3_1_nonce_unique_per_packet() {
    let mut tx = Outbound::<Builtin>::aes128gcm(SPI, &KEYMAT).unwrap();
    let payload = b"same payload data";

    let mut pkt1 = vec![0; tx.packet_len(payload.len()).unwrap()];
    let mut pkt2 = vec![0; tx.packet_len(payload.len()).unwrap()];

    tx.seal(17, payload, &mut pkt1).unwrap();
    tx.seal(17, payload, &mut pkt2).unwrap();

    // Explicit IV is located at bytes 8..16 of ESP packet
    let iv1 = &pkt1[8..16];
    let iv2 = &pkt2[8..16];
    assert_ne!(iv1, iv2);
}