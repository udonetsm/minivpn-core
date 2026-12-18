use ike_crypto::{Error, KeyLens, SkAlg, SkKey};

#[test]
fn rfc7296_sec3_14_sk_alg_from_ids_valid() {
    // RFC 7296, Section 3.14 & RFC 4868, Section 2.1: ENCR_AES_CBC (12) + AUTH_HMAC_SHA256_128 (12)
    let alg = SkAlg::from_ids(12, 128, 12).expect("AES-128-CBC + SHA256-128 MUST be supported");
    assert_eq!(alg.key_lens(), KeyLens { encr: 16, integ: 32 });
    assert_eq!(alg.iv_len(), 16);
    assert_eq!(alg.icv_len(), 16);
}

#[test]
fn rfc7296_sec3_14_sk_alg_from_ids_unsupported() {
    // RFC 7296, Section 3.14: Unsupported algorithm IDs or key sizes MUST return Error::Unsupported
    assert_eq!(SkAlg::from_ids(999, 128, 12), Err(Error::Unsupported));
    assert_eq!(SkAlg::from_ids(12, 192, 12), Err(Error::Unsupported)); // 192-bit AES not supported
    assert_eq!(SkAlg::from_ids(20, 128, 12), Err(Error::Unsupported)); // GCM with non-zero integ
}

#[test]
fn rfc7296_sec3_14_sk_key_new_valid() {
    // RFC 7296, Section 3.14 & RFC 5282, Section 7.1: Valid SkKey creation for CBC and GCM
    let cbc_alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let cbc_lens = cbc_alg.key_lens();
    let sk_e = vec![0x11u8; cbc_lens.encr];
    let sk_a = vec![0x22u8; cbc_lens.integ];
    let sk_key_cbc = SkKey::new(cbc_alg, &sk_e, &sk_a);
    assert!(sk_key_cbc.is_ok());

    let gcm_alg = SkAlg::from_ids(20, 128, 0).unwrap();
    let gcm_lens = gcm_alg.key_lens();
    let sk_e_gcm = vec![0x33u8; gcm_lens.encr];
    let sk_a_gcm = vec![];
    let sk_key_gcm = SkKey::new(gcm_alg, &sk_e_gcm, &sk_a_gcm);
    assert!(sk_key_gcm.is_ok());
}

#[test]
fn rfc7296_sec3_14_sk_key_new_invalid_len() {
    // RFC 7296, Section 3.14: Incorrect key lengths MUST return Error::KeyLength
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let lens = alg.key_lens();
    let short_sk_e = vec![0x11u8; lens.encr - 1];
    let sk_a = vec![0x22u8; lens.integ];

    let err = match SkKey::new(alg, &short_sk_e, &sk_a) {
        Err(e) => e,
        Ok(_) => panic!("Invalid key length MUST return Error::KeyLength"),
    };
    assert_eq!(err, Error::KeyLength);
}

#[test]
fn rfc7296_sec3_14_sk_seal_and_open_cbc_roundtrip() {
    // RFC 7296, Section 3.14 & RFC 3602, Section 2.1: AES-CBC seal and open roundtrip
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let _lens = alg.key_lens();
    let sk_e = [0x11u8; 16];
    let sk_a = [0x22u8; 32];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 4;
    let inner_len = 11;
    let data_len = alg.data_len(inner_len);
    let total_len = head_len + alg.iv_len() + data_len + alg.icv_len();
    let mut msg = vec![0u8; total_len];

    // Put mock header and inner payload
    msg[..head_len].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    let iv_at = head_len;
    msg[iv_at..iv_at + 16].copy_from_slice(&[0x55u8; 16]); // unpredictable IV
    let inner_at = iv_at + 16;
    msg[inner_at..inner_at + inner_len].copy_from_slice(b"hello_ikev2");
    key.seal(&mut msg, head_len, inner_len).expect("CBC seal MUST succeed");

    let range = key.open(&mut msg, head_len).expect("CBC open MUST succeed");
    assert_eq!(&msg[range], b"hello_ikev2");
}

#[test]
fn rfc5282_sec5_1_sk_seal_and_open_gcm_roundtrip() {
    // RFC 5282, Section 5.1 & 7.1: AES-GCM seal and open roundtrip
    let alg = SkAlg::from_ids(20, 128, 0).unwrap(); // AES-128-GCM-16
    let _lens = alg.key_lens();
    let sk_e = [0x11u8; 20]; // 16 key + 4 salt
    let key = SkKey::new(alg, &sk_e, &[]).unwrap();

    let head_len = 4;
    let inner_len = 11;
    let data_len = alg.data_len(inner_len); // GCM data_len equals inner_len (block_len = 1)
    let total_len = head_len + alg.iv_len() + data_len + alg.icv_len();
    let mut msg = vec![0u8; total_len];

    msg[..head_len].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    let iv_at = head_len;
    msg[iv_at..iv_at + 8].copy_from_slice(&[0x66u8; 8]); // explicit IV
    let inner_at = iv_at + 8;
    msg[inner_at..inner_at + inner_len].copy_from_slice(b"gcm_payload");
    key.seal(&mut msg, head_len, inner_len).expect("GCM seal MUST succeed");

    let range = key.open(&mut msg, head_len).expect("GCM open MUST succeed");
    assert_eq!(&msg[range], b"gcm_payload");
}

#[test]
fn rfc7296_sec3_14_sk_open_tampered_ciphertext_rejection() {
    // RFC 7296, Section 3.14: Tampered ciphertext MUST be rejected
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let sk_e = [0x11u8; 16];
    let sk_a = [0x22u8; 32];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 4;
    let inner_len = 11;
    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();
    let mut msg = vec![0u8; total_len];
    msg[..head_len].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    msg[head_len..head_len + 16].copy_from_slice(&[0x55u8; 16]);
    msg[head_len + 16..head_len + 16 + inner_len].copy_from_slice(b"hello_ikev2");

    key.seal(&mut msg, head_len, inner_len).unwrap();

    // Tamper with ciphertext
    let data_pos = head_len + alg.iv_len();
    msg[data_pos] ^= 0xff;

    assert!(key.open(&mut msg, head_len).is_err());
}

#[test]
fn rfc7296_sec3_14_sk_open_tampered_icv_rejection() {
    // RFC 7296, Section 3.14: Tampered ICV/checksum MUST return Error::Integrity
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let sk_e = [0x11u8; 16];
    let sk_a = [0x22u8; 32];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 4;
    let inner_len = 11;
    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();
    let mut msg = vec![0u8; total_len];
    msg[..head_len].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    msg[head_len..head_len + 16].copy_from_slice(&[0x55u8; 16]);
    msg[head_len + 16..head_len + 16 + inner_len].copy_from_slice(b"hello_ikev2");

    key.seal(&mut msg, head_len, inner_len).unwrap();

    // Tamper with ICV at the end of message
    let last_idx = msg.len() - 1;
    msg[last_idx] ^= 0xff;

    let err = key.open(&mut msg, head_len).expect_err("Tampered ICV MUST fail");
    assert_eq!(err, Error::Integrity);
}