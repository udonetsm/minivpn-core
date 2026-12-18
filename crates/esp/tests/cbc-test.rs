//! AES-CBC and HMAC tests (RFC 3602, RFC 2404, RFC 4868).
#![cfg(feature = "aes-cbc")]

use esp::{Builtin, Error, Header, Inbound, Open, Outbound, Seal, Transform};

const SPI: u32 = 0x1234_5678;

// ENCR_AES_CBC (RFC 3602, section 5.3)
const ENCR_AES_CBC: u16 = 12;
// AUTH_HMAC_SHA1_96 (RFC 2404)
const AUTH_SHA1_96: u16 = 2;
// AUTH_HMAC_SHA2_256_128 (RFC 4868, section 2.6)
const AUTH_SHA256_128: u16 = 12;

// RFC 3602 section 5.3 & RFC 2404: AES-128-CBC with HMAC-SHA1-96.
// Sealing a payload with Outbound and opening with Inbound returns identical payload.
#[test]
fn rfc3602_5_3_aes128_cbc_sha1_96_seal_open_roundtrip() {
    // 16 octets key + 20 octets auth key = 36 octets keymat
    let keymat = [0x5a; 36];
    let tx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();
    let rx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"AES-128-CBC test payload with SHA1-96";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, payload);
}

// RFC 4868 section 2.6: AES-256-CBC with HMAC-SHA256-128.
// Sealing a payload with Outbound and opening with Inbound returns identical payload.
#[test]
fn rfc4868_2_6_aes256_cbc_sha256_128_seal_open_roundtrip() {
    // 32 octets key + 32 octets auth key = 64 octets keymat
    let keymat = [0x3c; 64];
    let tx_transform = Builtin::new(ENCR_AES_CBC, 256, AUTH_SHA256_128, &keymat).unwrap();
    let rx_transform = Builtin::new(ENCR_AES_CBC, 256, AUTH_SHA256_128, &keymat).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"AES-256-CBC with HMAC-SHA256-128 roundtrip test";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(6, payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 6);
    assert_eq!(opened.payload, payload);
}

// RFC 3602 section 2.4: AES-CBC requires 16-octet block padding.
// Outbound handles arbitrary payload lengths, padding them to 16-octet block boundaries.
#[test]
fn rfc3602_2_4_padding_and_block_alignment() {
    let keymat = [0x11; 36];
    let tx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();
    let rx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    // Test payload sizes that are not multiples of 16
    for size in [1, 7, 15, 17, 31, 33] {
        let payload = vec![0xa5; size];
        let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
        let len = tx.seal(17, &payload, &mut packet).unwrap();

        let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
        assert_eq!(opened.next_header, 17);
        assert_eq!(opened.payload, payload);
    }
}

// RFC 2404 & RFC 4303 section 3.4.4.2: Corrupting the ICV causes integrity failure.
#[test]
fn rfc2404_integrity_failure_corrupted_icv() {
    let keymat = [0x22; 36];
    let tx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();
    let rx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"tamper test payload";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    // Corrupt the last byte of ICV
    packet[len - 1] ^= 0xff;

    assert_eq!(rx.open(&mut packet[..len]), Err(Error::Integrity));
}

// RFC 3602 & RFC 4303 section 3.4.4.2: Corrupting ciphertext causes HMAC verification failure.
#[test]
fn rfc3602_integrity_failure_corrupted_ciphertext() {
    let keymat = [0x33; 36];
    let tx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();
    let rx_transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();

    let mut tx = Outbound::new(SPI, false, tx_transform).unwrap();
    let mut rx = Inbound::new(SPI, false, rx_transform).unwrap();

    let payload = b"ciphertext tamper payload";
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(17, payload, &mut packet).unwrap();

    // Corrupt a byte in the payload ciphertext (after SPI, Seq, IV)
    packet[20] ^= 0xff;

    assert_eq!(rx.open(&mut packet[..len]), Err(Error::Integrity));
}

// RFC 3602 / RFC 2404: Keying material with incorrect length returns Error::KeyLength.
#[test]
fn rfc3602_keymat_length_error() {
    let short_keymat = [0x00; 20]; // 36 required for AES-128 + SHA1-96
    assert_eq!(
        Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &short_keymat).err(),
        Some(Error::KeyLength)
    );
}

// RFC 7296 section 3.3.2: Unsupported algorithm parameters return Error::Unsupported.
#[test]
fn rfc7296_3_3_2_unsupported_algorithm_error() {
    let keymat = [0x00; 36];
    // Invalid transform ID 999
    assert_eq!(
        Builtin::new(999, 128, AUTH_SHA1_96, &keymat).err(),
        Some(Error::Unsupported)
    );
}

// RFC 3602 section 2: Decrypting unaligned data (not a multiple of 16 bytes) returns Error::Malformed.
#[test]
fn rfc3602_2_malformed_packet_unaligned_length() {
    let keymat = [0x44; 36];
    let mut transform = Builtin::new(ENCR_AES_CBC, 128, AUTH_SHA1_96, &keymat).unwrap();

    let header = Header { spi: SPI, seq: 1, esn: false };
    let iv = [0xaa; 16];
    let mut unaligned_data = [0u8; 15]; // Not a multiple of 16
    let icv = [0x00; 12];

    assert_eq!(
        transform.open(header, &iv, &mut unaligned_data, &icv),
        Err(Error::Malformed)
    );
}