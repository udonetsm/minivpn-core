
use ike_crypto::{Error, Prf};
#[test]
fn rfc7296_sec3_3_2_prf_transform_ids_and_lengths() {
    // RFC 7296, Section 3.3.2: PRF transform IDs 2 and 5 identify HMAC-SHA1 and HMAC-SHA2-256.
    assert_eq!(Prf::from_id(2), Some(Prf::HmacSha1));
    assert_eq!(Prf::from_id(5), Some(Prf::HmacSha256));
    assert_eq!(Prf::from_id(0), None);
    assert_eq!(Prf::from_id(65535), None);

    // RFC 7296, Section 2.13: HMAC PRF output length is the underlying hash output length.
    assert_eq!(Prf::HmacSha1.out_len(), 20);
    assert_eq!(Prf::HmacSha256.out_len(), 32);
}

#[test]
fn rfc4868_sec2_7_1_prf_hmac_sha256_vector() {
    // RFC 4868, Section 2.7.1: PRF-HMAC-SHA-256 Test Case PRF-2.
    let key = b"Jefe";
    let data1: &[u8] = b"what do ya want ";
    let data2: &[u8] = b"for nothing?";
    let expected = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
    ];
    let mut out = [0xa5; 40];

    let len = Prf::HmacSha256
        .evaluate(key, &[data1, data2], &mut out)
        .expect("RFC 4868 PRF test vector MUST be accepted");

    assert_eq!(len, expected.len());
    assert_eq!(&out[..len], &expected);
    assert_eq!(&out[len..], &[0xa5; 8]);
}

#[test]
fn rfc7296_sec2_13_prf_evaluate_rejects_short_output_buffers() {
    // RFC 7296, Section 2.13: The output buffer must hold the full PRF output.
    let mut sha1_out = [0xa5; 19];
    let mut sha256_out = [0xa5; 31];

    assert_eq!(
        Prf::HmacSha1.evaluate(b"key", &[b"data"], &mut sha1_out),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        Prf::HmacSha256.evaluate(b"key", &[b"data"], &mut sha256_out),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(sha1_out, [0xa5; 19]);
    assert_eq!(sha256_out, [0xa5; 31]);
}

#[test]
fn rfc7296_sec2_13_prf_plus_matches_recurrence() {
    // RFC 7296, Section 2.13: Each prf+ block is prf(K, T(n-1) | S | counter).
    let key = b"prf-plus-key";
    let seed = b"prf-plus-seed";

    for prf in [Prf::HmacSha1, Prf::HmacSha256] {
        let block_len = prf.out_len();
        let mut expected = [0u8; 71];
        let mut previous = [0u8; 32];
        let mut previous_len = 0;

        for (index, chunk) in expected.chunks_mut(block_len).enumerate() {
            let counter = [(index + 1) as u8];
            let data = [&previous[..previous_len], &seed[..], &counter[..]];
            let mut block = [0u8; 32];

            prf.evaluate(key, &data, &mut block)
                .expect("Each RFC 7296 prf+ recurrence block MUST be computable");
            chunk.copy_from_slice(&block[..chunk.len()]);
            previous = block;
            previous_len = block_len;
        }

        let mut actual = [0u8; 71];
        prf.plus(key, &[seed], &mut actual)
            .expect("RFC 7296 prf+ output within the 255-block limit MUST succeed");

        assert_eq!(actual, expected);
    }
}

#[test]
fn rfc7296_sec2_13_prf_plus_rejects_more_than_255_blocks() {
    // RFC 7296, Section 2.13: prf+ is undefined beyond 255 PRF-output blocks.
    let mut out = [0xa5; 20 * 255 + 1];

    assert_eq!(
        Prf::HmacSha1.plus(b"key", &[b"seed"], &mut out),
        Err(Error::TooLong)
    );
    assert!(out.iter().all(|&byte| byte == 0xa5));
}