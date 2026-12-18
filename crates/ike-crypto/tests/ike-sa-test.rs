use ike_crypto::{
    Error, Exchange, IkeKeys, KeyLens, Prf, skeyseed, skeyseed_rekey,
};

#[test]
fn rfc7296_sec2_14_skeyseed_matches_prf_formula() {
    // RFC 7296, Section 2.14: SKEYSEED MUST equal prf(Ni | Nr, g^ir).
    let prf = Prf::HmacSha256;
    let ni = [0x11; 16];
    let nr = [0x22; 16];
    let shared = [0x33; 32];
    let mut expected = [0u8; 32];
    let mut actual = [0u8; 32];

    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&ni);
    key[16..].copy_from_slice(&nr);

    assert_eq!(
        prf.evaluate(&key, &[&shared], &mut expected).unwrap(),
        32
    );
    assert_eq!(
        skeyseed(prf, &ni, &nr, &shared, &mut actual).unwrap(),
        32
    );
    assert_eq!(actual, expected);
}

#[test]
fn rfc7296_sec3_9_skeyseed_rejects_out_of_range_nonces() {
    // RFC 7296, Section 3.9: Nonce Data MUST contain 16 through 256 octets.
    let prf = Prf::HmacSha256;
    let too_short = [0x11; 15];
    let valid = [0x22; 16];
    let too_long = [0x33; 257];
    let shared = [0x44; 32];
    let mut out = [0u8; 32];

    assert_eq!(
        skeyseed(prf, &too_short, &valid, &shared, &mut out),
        Err(Error::Nonce)
    );
    assert_eq!(
        skeyseed(prf, &valid, &too_short, &shared, &mut out),
        Err(Error::Nonce)
    );
    assert_eq!(
        skeyseed(prf, &too_long, &valid, &shared, &mut out),
        Err(Error::Nonce)
    );
    assert_eq!(
        skeyseed(prf, &valid, &too_long, &shared, &mut out),
        Err(Error::Nonce)
    );
}

#[test]
fn rfc7296_sec2_14_skeyseed_accepts_maximum_nonce_length() {
    // RFC 7296, Section 3.9: 256 octets is the maximum nonce length.
    let prf = Prf::HmacSha256;
    let ni = [0x11; 256];
    let nr = [0x22; 256];
    let shared = [0x33; 32];
    let mut out = [0u8; 32];

    assert_eq!(
        skeyseed(prf, &ni, &nr, &shared, &mut out).unwrap(),
        32
    );
}

#[test]
fn rfc7296_sec2_14_skeyseed_rejects_short_output_buffer() {
    // RFC 7296, Sections 2.13 and 2.14: The full PRF output MUST fit in the output buffer.
    let prf = Prf::HmacSha256;
    let ni = [0x11; 16];
    let nr = [0x22; 16];
    let shared = [0x33; 32];
    let mut out = [0u8; 31];

    assert_eq!(
        skeyseed(prf, &ni, &nr, &shared, &mut out),
        Err(Error::BufferTooSmall)
    );
}

#[test]
fn rfc7296_sec2_18_skeyseed_rekey_matches_old_prf_formula() {
    // RFC 7296, Section 2.18: Rekey SKEYSEED MUST use
    // prf(SK_d(old), g^ir(new) | Ni | Nr), with the old IKE SA PRF.
    let old_prf = Prf::HmacSha1;
    let old_sk_d = [0x10; 20];
    let shared = [0x20; 32];
    let ni = [0x30; 16];
    let nr = [0x40; 16];
    let mut expected = [0u8; 20];
    let mut actual = [0u8; 20];

    assert_eq!(
        old_prf
            .evaluate(&old_sk_d, &[&shared, &ni, &nr], &mut expected)
            .unwrap(),
        20
    );
    assert_eq!(
        skeyseed_rekey(
            old_prf,
            &old_sk_d,
            &shared,
            &ni,
            &nr,
            &mut actual,
        )
        .unwrap(),
        20
    );
    assert_eq!(actual, expected);
}

#[test]
fn rfc7296_sec2_18_skeyseed_rekey_rejects_short_output_buffer() {
    // RFC 7296, Section 2.18: The old PRF output MUST completely fit in the buffer.
    let prf = Prf::HmacSha256;
    let mut out = [0u8; 31];

    assert_eq!(
        skeyseed_rekey(
            prf,
            &[0x10; 32],
            &[0x20; 32],
            &[0x30; 16],
            &[0x40; 16],
            &mut out,
        ),
        Err(Error::BufferTooSmall)
    );
}

#[test]
fn rfc7296_sec2_14_ike_keys_match_prf_plus_order() {
    // RFC 7296, Section 2.14: prf+ output MUST be split into
    // SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, and SK_pr, in that order.
    let prf = Prf::HmacSha256;
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let skeyseed = [0x11; 32];
    let spi_i = [0x01; 8];
    let spi_r = [0x02; 8];
    let exchange = Exchange {
        ni: &[0x03; 16],
        nr: &[0x04; 16],
        spi_i: &spi_i,
        spi_r: &spi_r,
    };

    let mut expected = [0u8; 160];
    prf.plus(
        &skeyseed,
        &[exchange.ni, exchange.nr, exchange.spi_i, exchange.spi_r],
        &mut expected,
    )
    .unwrap();

    let mut buffer = [0u8; 160];
    let keys = IkeKeys::derive(prf, &skeyseed, exchange, lens, &mut buffer).unwrap();

    assert_eq!(keys.sk_d, &expected[0..32]);
    assert_eq!(keys.sk_ai, &expected[32..48]);
    assert_eq!(keys.sk_ar, &expected[48..64]);
    assert_eq!(keys.sk_ei, &expected[64..80]);
    assert_eq!(keys.sk_er, &expected[80..96]);
    assert_eq!(keys.sk_pi, &expected[96..128]);
    assert_eq!(keys.sk_pr, &expected[128..160]);
}

#[test]
fn rfc7296_sec2_14_ike_keys_support_aead_without_integrity_key() {
    // RFC 7296, Section 3.3: An AEAD transform has an integrity key length of zero.
    let prf = Prf::HmacSha256;
    let lens = KeyLens {
        encr: 20,
        integ: 0,
    };
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let exchange = Exchange {
        ni: &[0x33; 16],
        nr: &[0x44; 16],
        spi_i: &spi_i,
        spi_r: &spi_r,
    };

    let mut buffer = vec![0u8; IkeKeys::size(prf, lens)];
    let keys = IkeKeys::derive(prf, &[0x55; 32], exchange, lens, &mut buffer).unwrap();

    assert_eq!(IkeKeys::size(prf, lens), 136);
    assert_eq!(keys.sk_d.len(), 32);
    assert!(keys.sk_ai.is_empty());
    assert!(keys.sk_ar.is_empty());
    assert_eq!(keys.sk_ei.len(), 20);
    assert_eq!(keys.sk_er.len(), 20);
    assert_eq!(keys.sk_pi.len(), 32);
    assert_eq!(keys.sk_pr.len(), 32);
}

#[test]
fn rfc7296_sec2_14_ike_keys_rejects_short_output_buffer() {
    // RFC 7296, Section 2.14: All seven IKE SA key fields MUST fit in the caller buffer.
    let prf = Prf::HmacSha256;
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let exchange = Exchange {
        ni: &[0x33; 16],
        nr: &[0x44; 16],
        spi_i: &spi_i,
        spi_r: &spi_r,
    };
    let mut short = vec![0u8; IkeKeys::size(prf, lens) - 1];

    let err = match IkeKeys::derive(prf, &[0x55; 32], exchange, lens, &mut short) {
        Ok(_) => panic!("Small buffer MUST return Error::BufferTooSmall"),
        Err(error) => error,
    };
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_9_skeyseed_accepts_minimum_nonce_length() {
    // RFC 7296, Section 3.9: Each nonce MUST contain at least 16 octets.
    let prf = Prf::HmacSha1;
    let ni = [0x11; 16];
    let nr = [0x22; 16];
    let shared = [0x33; 32];
    let mut out = [0u8; 20];

    assert_eq!(
        skeyseed(prf, &ni, &nr, &shared, &mut out).unwrap(),
        20
    );
}

#[test]
fn rfc7296_sec2_18_skeyseed_rekey_rejects_out_of_range_nonces() {
    // RFC 7296, Sections 2.18 and 3.9: Rekey Ni and Nr MUST be 16 through 256 octets.
    let prf = Prf::HmacSha256;
    let shared = [0x44; 32];
    let valid = [0x55; 16];
    let too_short = [0x66; 15];
    let too_long = [0x77; 257];

    for (ni, nr) in [
        (too_short.as_slice(), valid.as_slice()),
        (valid.as_slice(), too_short.as_slice()),
        (too_long.as_slice(), valid.as_slice()),
        (valid.as_slice(), too_long.as_slice()),
    ] {
        let mut out = [0xa5; 32];

        assert_eq!(
            skeyseed_rekey(prf, &[0x11; 32], &shared, ni, nr, &mut out),
            Err(Error::Nonce)
        );
        assert_eq!(out, [0xa5; 32]);
    }
}

#[test]
fn rfc7296_sec2_18_skeyseed_rekey_accepts_boundary_nonce_lengths() {
    // RFC 7296, Sections 2.18 and 3.9: 16 and 256 octets are valid nonce lengths.
    let prf = Prf::HmacSha256;
    let shared = [0x44; 32];
    let minimum = [0x55; 16];
    let maximum = [0x66; 256];

    for (ni, nr) in [
        (minimum.as_slice(), minimum.as_slice()),
        (maximum.as_slice(), maximum.as_slice()),
    ] {
        let mut out = [0u8; 32];

        assert_eq!(
            skeyseed_rekey(prf, &[0x11; 32], &shared, ni, nr, &mut out).unwrap(),
            32
        );
    }
}

#[test]
fn rfc7296_sec2_14_skeyseed_rejects_hmac_sha1_short_output_buffer() {
    // RFC 7296, Section 2.14: The complete 20-octet HMAC-SHA1 output MUST fit.
    let prf = Prf::HmacSha1;
    let mut out = [0xa5; 19];

    assert_eq!(
        skeyseed(
            prf,
            &[0x11; 16],
            &[0x22; 16],
            &[0x33; 32],
            &mut out,
        ),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(out, [0xa5; 19]);
}

#[test]
fn rfc7296_sec2_14_skeyseed_rekey_rejects_short_hmac_sha1_output_buffer() {
    // RFC 7296, Section 2.18: The complete old-PRF output MUST fit in the buffer.
    let mut out = [0xa5; 19];

    assert_eq!(
        skeyseed_rekey(
            Prf::HmacSha1,
            &[0x11; 20],
            &[0x22; 32],
            &[0x33; 16],
            &[0x44; 16],
            &mut out,
        ),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(out, [0xa5; 19]);
}

#[test]
fn rfc7296_sec2_14_skeyseed_rekey_rejects_wrong_sk_d_length() {
    // RFC 7296, Section 2.14: SK_d MUST use the preferred PRF key size.
    let shared = [0x22; 32];
    let ni = [0x33; 16];
    let nr = [0x44; 16];
    let mut out = [0u8; 32];

    assert_eq!(
        skeyseed_rekey(Prf::HmacSha1, &[0x11; 19], &shared, &ni, &nr, &mut out),
        Err(Error::KeyLength)
    );
    assert_eq!(
        skeyseed_rekey(Prf::HmacSha256, &[0x11; 31], &shared, &ni, &nr, &mut out),
        Err(Error::KeyLength)
    );
}

#[test]
fn rfc7296_sec2_14_ike_keys_rejects_wrong_skeyseed_length() {
    // RFC 7296, Section 2.14: SKEYSEED MUST have the negotiated PRF output length.
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };

    for (prf, seed_len) in [
        (Prf::HmacSha1, 19),
        (Prf::HmacSha256, 31),
    ] {
        let exchange = Exchange {
            ni: &[0x33; 16],
            nr: &[0x44; 16],
            spi_i: &spi_i,
            spi_r: &spi_r,
        };
        let mut buffer = vec![0u8; IkeKeys::size(prf, lens)];
        let mut wrong_seed = vec![0x55; seed_len];

        let err = match IkeKeys::derive(
            prf,
            &mut wrong_seed,
            exchange,
            lens,
            &mut buffer,
        ) {
            Ok(_) => panic!("Wrong SKEYSEED length MUST return Error::KeyLength"),
            Err(error) => error,
        };
        assert_eq!(err, Error::KeyLength);
    }
}

#[test]
fn rfc7296_sec3_9_ike_keys_rejects_out_of_range_nonces() {
    // RFC 7296, Section 3.9: Both exchange nonces MUST contain 16 through 256 octets.
    let prf = Prf::HmacSha256;
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let valid = [0x33; 16];
    let too_short = [0x44; 15];
    let too_long = [0x55; 257];

    for (ni, nr) in [
        (too_short.as_slice(), valid.as_slice()),
        (valid.as_slice(), too_short.as_slice()),
        (too_long.as_slice(), valid.as_slice()),
        (valid.as_slice(), too_long.as_slice()),
    ] {
        let exchange = Exchange {
            ni,
            nr,
            spi_i: &spi_i,
            spi_r: &spi_r,
        };
        let mut buffer = vec![0u8; IkeKeys::size(prf, lens)];

        let err = match IkeKeys::derive(
            prf,
            &[0x66; 32],
            exchange,
            lens,
            &mut buffer,
        ) {
            Ok(_) => panic!("Out-of-range nonce MUST return Error::Nonce"),
            Err(error) => error,
        };
        assert_eq!(err, Error::Nonce);
    }
}

#[test]
fn rfc7296_sec2_14_ike_keys_rejects_short_hmac_sha1_output_buffer() {
    // RFC 7296, Section 2.14: The complete HMAC-SHA1-derived IKE key material MUST fit.
    let prf = Prf::HmacSha1;
    let lens = KeyLens {
        encr: 16,
        integ: 16,
    };
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let exchange = Exchange {
        ni: &[0x33; 16],
        nr: &[0x44; 16],
        spi_i: &spi_i,
        spi_r: &spi_r,
    };
    let mut short = vec![0u8; IkeKeys::size(prf, lens) - 1];

     let err = match IkeKeys::derive(
        prf,
        &[0x55; 20],
        exchange,
        lens,
        &mut short,
    ) {
        Ok(_) => panic!("Small buffer MUST return Error::BufferTooSmall"),
        Err(error) => error,
    };
    assert_eq!(err, Error::BufferTooSmall);
}