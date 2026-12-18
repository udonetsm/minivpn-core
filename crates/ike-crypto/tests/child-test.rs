use ike_crypto::{ChildKeys, ChildSeed, Error, KeyLens, Prf};

#[test]
fn rfc7296_sec2_17_child_keys_without_dh_match_formula() {
    // RFC 7296, Section 2.17: KEYMAT for a Child SA without DH is
    // prf+(SK_d, Ni | Nr); keys are ordered by initiator/responder direction.
    let prf = Prf::HmacSha256;
    let sk_d = [0x22u8; 32];
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let seed = ChildSeed {
        shared: None,
        ni: &ni,
        nr: &nr,
    };

    let mut expected = vec![0u8; ChildKeys::size(lens)];
    prf.plus(&sk_d, &[&ni, &nr], &mut expected)
        .expect("RFC 7296 prf+ expansion MUST succeed");

    let mut actual = vec![0u8; ChildKeys::size(lens)];
    let keys = ChildKeys::derive(prf, &sk_d, seed, lens, &mut actual)
        .expect("Child SA derivation without DH MUST succeed");

    assert_eq!(keys.encr_i, &expected[0..16]);
    assert_eq!(keys.integ_i, &expected[16..32]);
    assert_eq!(keys.encr_r, &expected[32..48]);
    assert_eq!(keys.integ_r, &expected[48..64]);
}

#[test]
fn rfc7296_sec2_17_child_keys_with_dh_match_formula() {
    // RFC 7296, Section 2.17: With DH, KEYMAT is
    // prf+(SK_d, g^ir (new) | Ni | Nr).
    let prf = Prf::HmacSha256;
    let sk_d = [0x22u8; 32];
    let shared = [0x44u8; 32];
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let lens = KeyLens {
        encr: 20,
        integ: 0,
    };
    let seed = ChildSeed {
        shared: Some(&shared),
        ni: &ni,
        nr: &nr,
    };

    let mut expected = vec![0u8; ChildKeys::size(lens)];
    prf.plus(&sk_d, &[&shared, &ni, &nr], &mut expected)
        .expect("RFC 7296 prf+ expansion with DH MUST succeed");

    let mut actual = vec![0u8; ChildKeys::size(lens)];
    let keys = ChildKeys::derive(prf, &sk_d, seed, lens, &mut actual)
        .expect("Child SA derivation with DH MUST succeed");

    assert_eq!(keys.encr_i, &expected[0..20]);
    assert!(keys.integ_i.is_empty());
    assert_eq!(keys.encr_r, &expected[20..40]);
    assert!(keys.integ_r.is_empty());
}

#[test]
fn rfc7296_sec2_17_child_keys_reject_short_output_buffer() {
    // RFC 7296, Section 2.17: KEYMAT keys must fit in the caller buffer.
    let prf = Prf::HmacSha256;
    let ni = [0x11u8; 16];
    let nr = [0x33u8; 16];
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let seed = ChildSeed {
        shared: None,
        ni: &ni,
        nr: &nr,
    };
    let mut short = vec![0u8; ChildKeys::size(lens) - 1];

    match ChildKeys::derive(prf, &[0x22u8; 32], seed, lens, &mut short) {
    Ok(_) => panic!("Small buffer MUST return Error::BufferTooSmall"),
    Err(error) => assert_eq!(error, Error::BufferTooSmall),
}
}

#[test]
fn rfc7296_sec3_9_child_keys_accept_nonce_boundaries() {
    // RFC 7296, Section 3.9: Nonces must contain between 16 and 256 octets.
    let prf = Prf::HmacSha256;
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };

    for nonce_len in [16usize, 256usize] {
        let ni = vec![0x11u8; nonce_len];
        let nr = vec![0x33u8; nonce_len];
        let seed = ChildSeed {
            shared: None,
            ni: &ni,
            nr: &nr,
        };
        let mut out = vec![0u8; ChildKeys::size(lens)];

        assert!(
            ChildKeys::derive(prf, &[0x22u8; 32], seed, lens, &mut out).is_ok(),
            "Nonce lengths of 16 and 256 octets MUST be accepted"
        );
    }
}

#[test]
fn rfc7296_sec3_9_child_keys_reject_invalid_nonce_lengths() {
    // RFC 7296, Section 3.9: Nonces shorter than 16 or longer than 256
    // octets MUST be rejected.
    let prf = Prf::HmacSha256;
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let valid = [0x33u8; 16];
    let too_short = [0x11u8; 15];
    let too_long = [0x44u8; 257];
    let mut out = vec![0u8; ChildKeys::size(lens)];

    for (ni, nr) in [
        (&too_short[..], &valid[..]),
        (&valid[..], &too_short[..]),
        (&too_long[..], &valid[..]),
        (&valid[..], &too_long[..]),
    ] {
        let seed = ChildSeed {
            shared: None,
            ni,
            nr,
        };

        match ChildKeys::derive(prf, &[0x22u8; 32], seed, lens, &mut out) {
        Ok(_) => panic!("Invalid nonce length MUST return Error::Nonce"),
        Err(error) => assert_eq!(error, Error::Nonce),
}
    }
}