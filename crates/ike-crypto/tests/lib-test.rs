use ike_crypto::{
    ChildKeys, ChildSeed, DhGroup, Error, Exchange, IkeKeys, KeyLens, Prf, SkAlg, SkKey,
    skeyseed, skeyseed_rekey,
};

// RFC 7296, Section 2.13: Keying Material for IKE SAs
// RFC 7296, Section 2.14: Keying Material for Child SAs
// RFC 7296, Section 2.17: Rekeying IKE SAs
// RFC 7296, Section 3.3: Transform Substructuring (PRFs, DH Groups, Encryption, Integrity)
// RFC 7296, Section 3.9: Nonce Payload (Size constraints: 16-256 octets)
// RFC 7296, Section 3.14: Encrypted Payload Protection
// RFC 3526, Sections 3 & 4: 2048-bit (Group 14) and 3072-bit (Group 15) MODP Groups
// RFC 5282, Section 7.1: Using AES-GCM in IKEv2
// RFC 5903, Section 2: Elliptic Curve Groups (Group 19, ECP256)
// RFC 6989, Section 2: Additional Diffie-Hellman Tests for IKEv2

// ============================================================================
// PRF Tests (RFC 7296 Section 2.13 & Section 3.3.2)
// ============================================================================

#[test]
fn rfc7296_sec3_3_prf_from_id_valid() {
    // RFC 7296, Section 3.3.2: PRF_HMAC_SHA1 is ID 2, PRF_HMAC_SHA2_256 is ID 5
    assert_eq!(Prf::from_id(2), Some(Prf::HmacSha1));
    assert_eq!(Prf::from_id(5), Some(Prf::HmacSha256));
}

#[test]
fn rfc7296_sec3_3_prf_from_id_unsupported() {
    // RFC 7296, Section 3.3.2: Unknown PRF IDs MUST return None
    assert_eq!(Prf::from_id(0), None);
    assert_eq!(Prf::from_id(1), None);
    assert_eq!(Prf::from_id(999), None);
}

#[test]
fn rfc7296_sec2_13_prf_out_len() {
    // RFC 7296, Section 2.13 & RFC 4868: HMAC-SHA1 output is 20 octets, HMAC-SHA256 is 32 octets
    assert_eq!(Prf::HmacSha1.out_len(), 20);
    assert_eq!(Prf::HmacSha256.out_len(), 32);
}

#[test]
fn rfc7296_sec2_13_prf_evaluate_sha1_positive() {
    // RFC 7296, Section 2.13: HMAC-SHA1 computation over multiple data slices
    let key = b"secret_key_12345";
    let data1 = b"hello_";
    let data2 = b"world";
    let mut out = [0u8; 20];

    let len = Prf::HmacSha1
        .evaluate(key, &[data1, data2], &mut out)
        .expect("Valid PRF HMAC-SHA1 execution MUST succeed");

    assert_eq!(len, 20);
    assert_ne!(out, [0u8; 20]);
}

#[test]
fn rfc7296_sec2_13_prf_evaluate_sha256_positive() {
    // RFC 7296, Section 2.13: HMAC-SHA256 computation over input data
    let key = b"sha256_key_material_for_testing";
    let data = b"sample_data_input";
    let mut out = [0u8; 32];

    let len = Prf::HmacSha256
        .evaluate(key, &[data], &mut out)
        .expect("Valid PRF HMAC-SHA256 execution MUST succeed");

    assert_eq!(len, 32);
    assert_ne!(out, [0u8; 32]);
}

#[test]
fn rfc7296_sec2_13_prf_evaluate_buffer_too_small() {
    // RFC 7296, Section 2.13: Output buffer smaller than output size MUST return BufferTooSmall
    let key = b"key";
    let data = b"data";
    let mut out = [0u8; 19]; // Needs 20 for HMAC-SHA1

    let err = Prf::HmacSha1
        .evaluate(key, &[data], &mut out)
        .expect_err("Small buffer MUST be rejected");

    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec2_13_prf_plus_positive() {
    // RFC 7296, Section 2.13: prf+ expansion (T1 | T2 | T3 ...)
    let key = b"prf_plus_key_123";
    let seed = b"prf_plus_seed_456";
    let mut out = [0u8; 64];

    Prf::HmacSha256
        .plus(key, &[seed], &mut out)
        .expect("Valid prf+ expansion MUST succeed");

    assert_ne!(out, [0u8; 64]);
}

#[test]
fn rfc7296_sec2_13_prf_plus_too_long() {
    // RFC 7296, Section 2.13: Requesting >255 blocks in prf+ MUST return TooLong
    let key = b"key";
    let seed = b"seed";
    // For HMAC-SHA1 (20 octets/block), 255 * 20 = 5100 octets max. Requesting 5101 octets MUST fail.
    let mut out = [0u8; 5101];

    let err = Prf::HmacSha1
        .plus(key, &[seed], &mut out)
        .expect_err("Requesting >255 prf+ blocks MUST return Error::TooLong");

    assert_eq!(err, Error::TooLong);
}

// ============================================================================
// Diffie-Hellman Tests (RFC 3526, RFC 5903, RFC 6989)
// ============================================================================

#[test]
fn rfc7296_sec3_3_dh_from_id_valid() {
    // RFC 7296, Section 3.3.2: Group 14 (Modp2048), Group 15 (Modp3072), Group 19 (Ecp256)
    assert_eq!(DhGroup::from_id(14), Ok(DhGroup::Modp2048));
    assert_eq!(DhGroup::from_id(15), Ok(DhGroup::Modp3072));
    assert_eq!(DhGroup::from_id(19), Ok(DhGroup::Ecp256));
}

#[test]
fn rfc7296_sec3_3_dh_from_id_unsupported() {
    // RFC 7296, Section 3.3.2: Unsupported DH groups MUST return Error::Unsupported
    assert_eq!(DhGroup::from_id(1), Err(Error::Unsupported));
    assert_eq!(DhGroup::from_id(2), Err(Error::Unsupported));
    assert_eq!(DhGroup::from_id(999), Err(Error::Unsupported));
}

#[test]
fn rfc3526_sec3_dh_modp2048_lengths() {
    // RFC 3526, Section 3: 2048-bit MODP Group (Group 14) lengths
    let group = DhGroup::Modp2048;
    assert_eq!(group.private_len(), 40);
    assert_eq!(group.public_len(), 256);
    assert_eq!(group.shared_len(), 256);
}

#[test]
fn rfc3526_sec4_dh_modp3072_lengths() {
    // RFC 3526, Section 4: 3072-bit MODP Group (Group 15) lengths
    let group = DhGroup::Modp3072;
    assert_eq!(group.private_len(), 40);
    assert_eq!(group.public_len(), 384);
    assert_eq!(group.shared_len(), 384);
}

#[test]
fn rfc5903_sec2_dh_ecp256_lengths() {
    // RFC 5903, Section 2: 256-bit Random ECP Group (Group 19) lengths
    let group = DhGroup::Ecp256;
    assert_eq!(group.private_len(), 32);
    assert_eq!(group.public_len(), 64); // X || Y coordinates without leading 0x04 (RFC 5903, Section 7)
    assert_eq!(group.shared_len(), 32);
}

#[test]
fn rfc3526_sec3_dh_modp2048_public_and_shared_positive() {
    // RFC 3526, Section 3: Diffie-Hellman exchange using Group 14 (MODP 2048)
    let group = DhGroup::Modp2048;

    let priv_a = [0x05u8; 40];
    let priv_b = [0x09u8; 40];

    let mut pub_a = [0u8; 256];
    let mut pub_b = [0u8; 256];

    let len_pub_a = group
        .public(&priv_a, &mut pub_a)
        .expect("Generating MODP2048 public key A MUST succeed");
    let len_pub_b = group
        .public(&priv_b, &mut pub_b)
        .expect("Generating MODP2048 public key B MUST succeed");

    assert_eq!(len_pub_a, 256);
    assert_eq!(len_pub_b, 256);

    let mut shared_a = [0u8; 256];
    let mut shared_b = [0u8; 256];

    let len_s_a = group
        .shared(&priv_a, &pub_b, &mut shared_a)
        .expect("Computing shared secret A MUST succeed");
    let len_s_b = group
        .shared(&priv_b, &pub_a, &mut shared_b)
        .expect("Computing shared secret B MUST succeed");

    assert_eq!(len_s_a, 256);
    assert_eq!(len_s_b, 256);
    assert_eq!(shared_a, shared_b, "DH Shared secrets derived by both parties MUST match");
}

#[test]
fn rfc5903_sec2_dh_ecp256_public_and_shared_positive() {
    // RFC 5903, Section 2: Diffie-Hellman exchange using Group 19 (ECP 256)
    let group = DhGroup::Ecp256;

    // Fixed 32-byte valid non-zero scalar values
    let mut priv_a = [0x01u8; 32];
    let mut priv_b = [0x02u8; 32];
    priv_a[31] = 0x05;
    priv_b[31] = 0x07;

    let mut pub_a = [0u8; 64];
    let mut pub_b = [0u8; 64];

    let len_pub_a = group
        .public(&priv_a, &mut pub_a)
        .expect("Generating ECP256 public key A MUST succeed");
    let len_pub_b = group
        .public(&priv_b, &mut pub_b)
        .expect("Generating ECP256 public key B MUST succeed");

    assert_eq!(len_pub_a, 64);
    assert_eq!(len_pub_b, 64);

    let mut shared_a = [0u8; 32];
    let mut shared_b = [0u8; 32];

    let len_s_a = group
        .shared(&priv_a, &pub_b, &mut shared_a)
        .expect("Computing ECP256 shared secret A MUST succeed");
    let len_s_b = group
        .shared(&priv_b, &pub_a, &mut shared_b)
        .expect("Computing ECP256 shared secret B MUST succeed");

    assert_eq!(len_s_a, 32);
    assert_eq!(len_s_b, 32);
    assert_eq!(shared_a, shared_b, "ECP256 shared secrets derived by both parties MUST match");
}

#[test]
fn rfc3526_sec3_dh_public_buffer_too_small() {
    // RFC 3526, Section 3: Buffer smaller than public_len MUST return BufferTooSmall
    let group = DhGroup::Modp2048;
    let priv_key = [0x01u8; 40];
    let mut small_pub = [0u8; 255]; // Needs 256

    let err = group
        .public(&priv_key, &mut small_pub)
        .expect_err("Small public key buffer MUST be rejected");

    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc3526_sec3_dh_shared_buffer_too_small() {
    // RFC 3526, Section 3: Buffer smaller than shared_len MUST return BufferTooSmall
    let group = DhGroup::Modp2048;
    let priv_a = [0x01u8; 40];
    let pub_b = [0x02u8; 256];
    let mut small_shared = [0u8; 255]; // Needs 256

    let err = group
        .shared(&priv_a, &pub_b, &mut small_shared)
        .expect_err("Small shared secret buffer MUST be rejected");

    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc6989_sec2_dh_peer_public_value_zero_rejection() {
    // RFC 6989, Section 2: Peer's public value y = 0 or y = 1 MUST be rejected with PublicValue
    let group = DhGroup::Modp2048;
    let priv_key = [0x05u8; 40];
    let pub_zero = [0u8; 256];
    let mut shared = [0u8; 256];

    let err = group
        .shared(&priv_key, &pub_zero, &mut shared)
        .expect_err("Public value y=0 MUST fail RFC 6989 validation");

    assert_eq!(err, Error::PublicValue);
}

#[test]
fn rfc6989_sec2_dh_peer_public_value_one_rejection() {
    // RFC 6989, Section 2: Peer's public value y = 1 MUST be rejected with PublicValue
    let group = DhGroup::Modp2048;
    let priv_key = [0x05u8; 40];
    let mut pub_one = [0u8; 256];
    pub_one[255] = 1; // y = 1
    let mut shared = [0u8; 256];

    let err = group
        .shared(&priv_key, &pub_one, &mut shared)
        .expect_err("Public value y=1 MUST fail RFC 6989 validation");

    assert_eq!(err, Error::PublicValue);
}

#[test]
fn rfc5903_sec2_dh_ecp256_invalid_public_key_rejection() {
    // RFC 5903, Section 2: Invalid ECP point format or off-curve point MUST return PublicValue
    let group = DhGroup::Ecp256;
    let mut priv_a = [0x01u8; 32];
    priv_a[31] = 0x05;

    let mut invalid_pub = [0u8; 65];
    invalid_pub[0] = 0x02; // Compressed point format not accepted (RFC 5903 requires uncompressed 0x04)
    let mut shared = [0u8; 32];

    let err = group
        .shared(&priv_a, &invalid_pub, &mut shared)
        .expect_err("Invalid ECP256 public key format MUST be rejected");

    assert_eq!(err, Error::PublicValue);
}

// ============================================================================
// IKE SA Key Derivation Tests (RFC 7296 Section 2.13 & Section 2.17)
// ============================================================================

#[test]
fn rfc7296_sec2_13_skeyseed_positive() {
    // RFC 7296, Section 2.13: SKEYSEED = prf(Ni | Nr, g^ir)
    let prf = Prf::HmacSha256;
    let ni = b"nonce_initiator_123";
    let nr = b"nonce_responder_456";
    let shared = b"dh_shared_secret_789";
    let mut out = [0u8; 32];

    let len = skeyseed(prf, ni, nr, shared, &mut out).expect("skeyseed derivation MUST succeed");
    assert_eq!(len, 32);
    assert_ne!(out, [0u8; 32]);
}

#[test]
fn rfc7296_sec2_17_skeyseed_rekey_positive() {
    // RFC 7296, Section 2.17: SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)
    let prf = Prf::HmacSha256;
    let sk_d = b"old_sk_d_material_32_bytes_long!";
    let shared = b"new_dh_shared_secret";
    let ni = b"new_nonce_i_123!";
    let nr = b"new_nonce_r_123!";
    let mut out = [0u8; 32];

    let len = skeyseed_rekey(prf, sk_d, shared, ni, nr, &mut out)
        .expect("skeyseed_rekey derivation MUST succeed");
    assert_eq!(len, 32);
    assert_ne!(out, [0u8; 32]);
}

#[test]
fn rfc7296_sec3_9_skeyseed_nonce_too_long() {
    // RFC 7296, Section 3.9: "Nonces MUST be between 16 and 256 octets"
    let prf = Prf::HmacSha256;
    let ni = [0u8; 257]; // >256 octets
    let nr = b"valid_nonce_r";
    let shared = b"dh_shared";
    let mut out = [0u8; 32];

    let err = skeyseed(prf, &ni, nr, shared, &mut out)
        .expect_err("Nonce longer than 256 octets MUST return Error::Nonce");

    assert_eq!(err, Error::Nonce);
}

#[test]
fn rfc7296_sec2_13_skeyseed_buffer_too_small() {
    // RFC 7296, Section 2.13: Buffer smaller than PRF output length MUST return BufferTooSmall
    let prf = Prf::HmacSha256;
    let ni = b"nonce_i_123456789";
    let nr = b"nonce_r_123456789";
    let shared = b"dh_shared";
    let mut out = [0u8; 31]; // Needs 32

    let err = skeyseed(prf, ni, nr, shared, &mut out)
        .expect_err("Small SKEYSEED buffer MUST return Error::BufferTooSmall");

    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec2_13_ike_keys_derivation_positive() {
    // RFC 7296, Section 2.13: Derivation of {SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr}
    let prf = Prf::HmacSha256;
    let skeyseed_bytes = [0x11u8; 32];
    let spi_i = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let spi_r = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
   let exchange = Exchange {
        ni: &[0x11u8; 16],
        nr: &[0x22u8; 16],
        spi_i: &spi_i,
        spi_r: &spi_r,
    };
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };

    let required_size = IkeKeys::size(prf, lens);
    let mut out_buf = vec![0u8; required_size];

    let keys = IkeKeys::derive(prf, &skeyseed_bytes, exchange, lens, &mut out_buf)
        .expect("IkeKeys derivation MUST succeed");

    assert_eq!(keys.sk_d.len(), 32);
    assert_eq!(keys.sk_ai.len(), 16);
    assert_eq!(keys.sk_ar.len(), 16);
    assert_eq!(keys.sk_ei.len(), 16);
    assert_eq!(keys.sk_er.len(), 16);
    assert_eq!(keys.sk_pi.len(), 32);
    assert_eq!(keys.sk_pr.len(), 32);
}

#[test]
fn rfc7296_sec2_13_ike_keys_buffer_too_small() {
    // RFC 7296, Section 2.13: Buffer smaller than IkeKeys::size() MUST return BufferTooSmall
    let prf = Prf::HmacSha256;
    let skeyseed_bytes = [0x11u8; 32];
    let spi_i = [0x01; 8];
    let spi_r = [0x02; 8];
    let initiator_nonce = [0x11u8; 16];
    let responder_nonce = [0x22u8; 16];

    let exchange = Exchange {
        ni: &initiator_nonce,
        nr: &responder_nonce,
        spi_i: &spi_i,
        spi_r: &spi_r,
    };
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };

    let required_size = IkeKeys::size(prf, lens);
    let mut small_buf = vec![0u8; required_size - 1];

    let err = match IkeKeys::derive(prf, &skeyseed_bytes, exchange, lens, &mut small_buf) {
        Err(e) => e,
        Ok(_) => panic!("Small buffer MUST return Error::BufferTooSmall"),
    };
    assert_eq!(err, Error::BufferTooSmall);
}

// ============================================================================
// Child SA Key Derivation Tests (RFC 7296 Section 2.14)
// ============================================================================

#[test]
fn rfc7296_sec2_14_child_keys_without_dh_positive() {
    // RFC 7296, Section 2.14: KEYMAT = prf+(SK_d, Ni | Nr)
    let prf = Prf::HmacSha256;
    let sk_d = [0x22u8; 32];
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let seed = ChildSeed {
        shared: None,
        ni: &ni,
        nr: &nr,
    };
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };

    let size = ChildKeys::size(lens);
    let mut out_buf = vec![0u8; size];

    let child_keys = ChildKeys::derive(prf, &sk_d, seed, lens, &mut out_buf)
        .expect("ChildKeys derivation without DH MUST succeed");

    assert_eq!(child_keys.encr_i.len(), 16);
    assert_eq!(child_keys.integ_i.len(), 16);
    assert_eq!(child_keys.encr_r.len(), 16);
    assert_eq!(child_keys.integ_r.len(), 16);
}

#[test]
fn rfc7296_sec2_14_child_keys_with_dh_positive() {
    // RFC 7296, Section 2.14: KEYMAT = prf+(SK_d, g^ir (new) | Ni | Nr)
    let prf = Prf::HmacSha256;
    let sk_d = [0x22u8; 32];
    let dh_shared = [0x33u8; 32];
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let seed = ChildSeed {
        shared: Some(&dh_shared),
        ni: &ni,
        nr: &nr,
    };
    let lens = KeyLens {
        encr: 32,
        integ: 0, // e.g. AES-GCM
    };

    let size = ChildKeys::size(lens);
    let mut out_buf = vec![0u8; size];

    let child_keys = ChildKeys::derive(prf, &sk_d, seed, lens, &mut out_buf)
        .expect("ChildKeys derivation with DH MUST succeed");

    assert_eq!(child_keys.encr_i.len(), 32);
    assert_eq!(child_keys.integ_i.len(), 0);
    assert_eq!(child_keys.encr_r.len(), 32);
    assert_eq!(child_keys.integ_r.len(), 0);
}

#[test]
fn rfc7296_sec2_14_child_keys_buffer_too_small() {
    // RFC 7296, Section 2.14: Output buffer smaller than ChildKeys::size() MUST return BufferTooSmall
    let prf = Prf::HmacSha256;
    let sk_d = [0x22u8; 32];
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let seed = ChildSeed {
        shared: None,
        ni: &ni,
        nr: &nr,
    };
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let size = ChildKeys::size(lens);
    let mut small_buf = vec![0u8; size - 1];

    let err = match ChildKeys::derive(prf, &sk_d, seed, lens, &mut small_buf) {
        Err(e) => e,
        Ok(_) => panic!("Small buffer MUST return Error::BufferTooSmall"),
    };
    assert_eq!(err, Error::BufferTooSmall);
}

// ============================================================================
// Encrypted Payload Protection Tests (RFC 7296 Section 3.14, RFC 5282)
// ============================================================================

#[test]
fn rfc7296_sec3_14_sk_alg_cbc_from_ids_valid() {
    // RFC 7296, Section 3.14 & RFC 4868, Section 2.1: ENCR_AES_CBC (12) + AUTH_HMAC_SHA256_128 (12)
    let alg = SkAlg::from_ids(12, 128, 12).expect("AES-128-CBC + SHA256-128 MUST be supported");
    assert_eq!(alg.key_lens(), KeyLens { encr: 16, integ: 32 });
    assert_eq!(alg.iv_len(), 16);
    assert_eq!(alg.icv_len(), 16);
}

#[test]
fn rfc5282_sec7_1_sk_alg_gcm16_from_ids_valid() {
    // RFC 5282, Section 7.1: ENCR_AES_GCM_16 (20) with integ=0 (AEAD)
    let alg128 = SkAlg::from_ids(20, 128, 0).expect("AES-128-GCM-16 MUST be supported");
    assert_eq!(alg128.key_lens(), KeyLens { encr: 20, integ: 0 }); // 16 key + 4 salt
    assert_eq!(alg128.iv_len(), 8);
    assert_eq!(alg128.icv_len(), 16);

    let alg256 = SkAlg::from_ids(20, 256, 0).expect("AES-256-GCM-16 MUST be supported");
    assert_eq!(alg256.key_lens(), KeyLens { encr: 36, integ: 0 }); // 32 key + 4 salt
}

#[test]
fn rfc7296_sec3_14_sk_alg_unsupported_combination() {
    // RFC 7296, Section 3.14: Unsupported algorithm IDs MUST return Error::Unsupported
    assert_eq!(SkAlg::from_ids(999, 128, 12), Err(Error::Unsupported));
    assert_eq!(SkAlg::from_ids(12, 192, 12), Err(Error::Unsupported)); // 192-bit not supported
    assert_eq!(SkAlg::from_ids(20, 128, 12), Err(Error::Unsupported)); // GCM with non-zero integ
}

#[test]
fn rfc7296_sec3_14_sk_key_new_key_length_mismatch() {
    // RFC 7296, Section 2.14: Incorrect key size MUST return Error::KeyLength
    let alg = SkAlg::from_ids(12, 128, 12).unwrap(); // Needs 16 encr, 16 integ
    let wrong_sk_e = [0x00u8; 15];
    let valid_sk_a = [0x00u8; 16];

    let err = match SkKey::new(alg, &wrong_sk_e, &valid_sk_a) {
        Err(e) => e,
        Ok(_) => panic!("Short sk_e MUST return Error::KeyLength"),
    };
    assert_eq!(err, Error::KeyLength);
}

#[test]
fn rfc7296_sec3_14_sk_seal_and_open_cbc_roundtrip() {
    // RFC 7296, Section 3.14: Encryption and decryption roundtrip for AES-CBC + HMAC-SHA256
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let sk_e = [0x01u8; 16];
    let sk_a = [0x02u8; 32];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 28 + 4; // IKE Header (28) + SK Payload Header (4)
    let payload = b"Hello, IKEv2 Encrypted Payload World!";
    let inner_len = payload.len();

    let data_at = head_len + alg.iv_len();

    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();    let mut buf = vec![0u8; total_len];

    // Pre-fill header and payload
    buf[..head_len].copy_from_slice(&[0xAAu8; 32]);
    buf[head_len..head_len + inner_len].copy_from_slice(payload);
    buf[data_at..data_at + inner_len].copy_from_slice(payload);
    key.seal(&mut buf, head_len, inner_len)
        .expect("Sealing payload MUST succeed");

    let decrypted_range = key
        .open(&mut buf, head_len)
        .expect("Opening payload MUST succeed");

    assert_eq!(&buf[decrypted_range], payload);
}

#[test]
fn rfc5282_sec7_1_sk_seal_and_open_gcm_roundtrip() {
    // RFC 5282, Section 7.1: Encryption and decryption roundtrip for AES-128-GCM-16
    let alg = SkAlg::from_ids(20, 128, 0).unwrap();
    let sk_e = [0x03u8; 20]; // 16 key + 4 salt
    let sk_a = [];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 28 + 4; // IKE Header (28) + SK Payload Header (4)
    let payload = b"AES-GCM Authenticated Encryption for IKEv2";
    let inner_len = payload.len();

    let data_at = head_len + alg.iv_len();
    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();
    let mut buf = vec![0u8; total_len];

    buf[..head_len].copy_from_slice(&[0xBBu8; 32]);
    buf[data_at..data_at + inner_len].copy_from_slice(payload);

    key.seal(&mut buf, head_len, inner_len)
        .expect("GCM sealing MUST succeed");

    let decrypted_range = key
        .open(&mut buf, head_len)
        .expect("GCM opening MUST succeed");

    assert_eq!(&buf[decrypted_range], payload);
}

#[test]
fn rfc7296_sec3_14_sk_open_tampered_icv_rejection() {
    // RFC 7296, Section 3.14: Tampered ICV MUST fail integrity check with Error::Integrity
    let alg = SkAlg::from_ids(12, 128, 12).unwrap();
    let sk_e = [0x01u8; 16];
    let sk_a = [0x02u8; 32];
    let key = SkKey::new(alg, &sk_e, &sk_a).unwrap();

    let head_len = 28+4; // IKE Header (28) + SK Payload Header (4)
    let payload = b"Sensitive Payload";
    let inner_len = payload.len();

    let data_at = head_len + alg.iv_len();

    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();    let mut buf = vec![0u8; total_len];
    buf[..head_len].copy_from_slice(&[0xCCu8; 32]);
    buf[head_len..head_len + inner_len].copy_from_slice(payload);
    buf[data_at..data_at + inner_len].copy_from_slice(payload);
    key.seal(&mut buf, head_len, inner_len).unwrap();

    // Corrupt the ICV byte at the end
    let last_idx = buf.len() - 1;
    buf[last_idx] ^= 0xFF;

    let err = key
        .open(&mut buf, head_len)
        .expect_err("Tampered ICV MUST fail with Error::Integrity");

    assert_eq!(err, Error::Integrity);
}

#[test]
fn rfc7296_sec3_14_sk_open_tampered_ciphertext_rejection() {
    // RFC 7296, Section 3.14: Tampered ciphertext MUST fail integrity check
    let alg = SkAlg::from_ids(20, 128, 0).unwrap(); // AES-GCM
    let sk_e = [0x05u8; 20];
    let key = SkKey::new(alg, &sk_e, &[]).unwrap();

    let head_len = 28 + 4; // IKE Header (28) + SK Payload (4)
    let payload = b"Authenticated Payload Data";
    let inner_len = payload.len();

    let data_at = head_len + alg.iv_len();
    let total_len = head_len + alg.iv_len() + alg.data_len(inner_len) + alg.icv_len();
    let mut buf = vec![0u8; total_len];
    buf[..head_len].copy_from_slice(&[0xDDu8; 32]);
    buf[data_at..data_at + inner_len].copy_from_slice(payload);
    key.seal(&mut buf, head_len, inner_len).unwrap();

    // Flip a byte in the IV / encrypted body
    buf[head_len + 2] ^= 0x01;

    let err = key
        .open(&mut buf, head_len)
        .expect_err("Tampered GCM ciphertext MUST fail integrity check");

    assert_eq!(err, Error::Integrity);
}