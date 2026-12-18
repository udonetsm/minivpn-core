//! PRF and prf+, RFC 7296, section 2.13.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

use crate::Error;

/// Longest output of the supported PRFs (RFC 4868, section 2.3).
pub const PRF_MAX_LEN: usize = 32;
/// The prf+ counter is one octet, 0x01 to 0xff inclusive
/// (RFC 7296, section 2.13).
const MAX_BLOCKS: usize = 255;

/// Negotiated pseudorandom function (RFC 7296, section 2.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    /// PRF_HMAC_SHA1 (RFC 7296, section 3.3.2).
    HmacSha1,
    /// PRF_HMAC_SHA2_256 (RFC 7296, section 3.3.2; RFC 4868).
    HmacSha256,
}

impl Prf {
    /// From the Transform ID (RFC 7296, section 3.3.2); `None` if unsupported.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            2 => Some(Prf::HmacSha1),
            5 => Some(Prf::HmacSha256),
            _ => None,
        }
    }

    /// Output size, which is also the preferred key size
    /// (RFC 7296, section 2.13).
    pub const fn out_len(self) -> usize {
        match self {
            Prf::HmacSha1 => 20,
            Prf::HmacSha256 => PRF_MAX_LEN,
        }
    }

    /// prf(key, data) into the start of `out`; returns `out_len`. `data` parts
    /// are concatenated; the key may have any length
    /// (RFC 7296, section 2.13).
    pub fn evaluate(self, key: &[u8], data: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
        let len = self.out_len();
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        match self {
            Prf::HmacSha1 => hmac::<Hmac<Sha1>>(key, &[], data, &[], out),
            Prf::HmacSha256 => hmac::<Hmac<Sha256>>(key, &[], data, &[], out),
        }
        Ok(len)
    }

    /// Fills all of `out` with prf+(key, seed), seed being the concatenated
    /// parts (RFC 7296, section 2.13).
    ///
    /// At most 255 * `out_len` octets, the 255th block included; a longer
    /// `out` is `TooLong` and is not changed.
    pub fn plus(self, key: &[u8], seed: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let len = self.out_len();
        if out.len() > MAX_BLOCKS * len {
            return Err(Error::TooLong);
        }
        // T(n-1); empty for T1.
        let mut previous = [0u8; PRF_MAX_LEN];
        let mut previous_len = 0;
        // The counter is taken from the range, so it is never incremented past
        // 0xff (RFC 7296, section 2.13).
        for (chunk, counter) in out.chunks_mut(len).zip(1..=u8::MAX) {
            let mut block = [0u8; PRF_MAX_LEN];
            let head = &previous[..previous_len];
            let tail = [counter];
            match self {
                Prf::HmacSha1 => hmac::<Hmac<Sha1>>(key, head, seed, &tail, &mut block[..len]),
                Prf::HmacSha256 => hmac::<Hmac<Sha256>>(key, head, seed, &tail, &mut block[..len]),
            }
            // The last block may be used partly.
            chunk.copy_from_slice(&block[..chunk.len()]);
            previous = block;
            previous_len = len;
        }
        Ok(())
    }
}

/// HMAC over `head | data | tail`; `out` is exactly the hash size
/// (RFC 7296, section 2.13).
fn hmac<M: Mac + hmac::digest::KeyInit>(
    key: &[u8],
    head: &[u8],
    data: &[&[u8]],
    tail: &[u8],
    out: &mut [u8],
) {
    // HMAC accepts a key of any length, so this cannot fail.
    let mut mac = <M as hmac::KeyInit>::new_from_slice(key).expect("HMAC key of any length");
    mac.update(head);
    for part in data {
        mac.update(part);
    }
    mac.update(tail);
    out.copy_from_slice(&mac.finalize().into_bytes());
}


#[cfg(test)]
mod tests {
    use super::*;

    fn reference_prf_plus(prf: Prf, key: &[u8], seed: &[u8], out: &mut [u8]) {
        let block_len = prf.out_len();
        let mut previous = [0u8; PRF_MAX_LEN];
        let mut previous_len = 0;

        for (index, chunk) in out.chunks_mut(block_len).enumerate() {
            let counter = [(index + 1) as u8];
            let data = [&previous[..previous_len], seed, &counter[..]];
            let mut block = [0u8; PRF_MAX_LEN];

            prf.evaluate(key, &data, &mut block)
                .expect("RFC 7296 prf+ recurrence block MUST be computable");
            chunk.copy_from_slice(&block[..chunk.len()]);
            previous = block;
            previous_len = block_len;
        }
    }

    #[test]
    fn rfc7296_sec2_13_private_max_blocks_constant() {
        // RFC 7296, Section 2.13: prf+ is defined for at most 255 PRF-output blocks.
        assert_eq!(MAX_BLOCKS, 255);
    }

    #[test]
    fn rfc4868_sec2_7_1_private_hmac_sha256_vector() {
        // RFC 4868, Section 2.7.1: PRF-HMAC-SHA-256 Test Case PRF-2.
        let key = b"Jefe";
        let mut out = [0u8; 32];
        let expected = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
        ];

        hmac::<Hmac<Sha256>>(
            key,
            b"what do ya ",
            &[b"want ", b"for nothing"],
            b"?",
            &mut out,
        );

        assert_eq!(out, expected);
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
        // RFC 7296, Section 2.13: prf+ concatenates successive recurrence blocks.
        let key = b"prf-plus-key";
        let seed = b"prf-plus-seed";

        for prf in [Prf::HmacSha1, Prf::HmacSha256] {
            let mut expected = [0u8; 71];
            reference_prf_plus(prf, key, seed, &mut expected);

            let mut actual = [0u8; 71];
            prf.plus(key, &[seed], &mut actual)
                .expect("RFC 7296 prf+ output within the 255-block limit MUST succeed");

            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn rfc7296_sec2_13_prf_plus_concatenates_seed_parts() {
        // RFC 7296, Section 2.13: Seed parts are concatenated before prf+ expansion.
        let key = b"prf-plus-key";
        let first: &[u8] = b"seed-part-one";
        let second: &[u8] = b"seed-part-two";

        for prf in [Prf::HmacSha1, Prf::HmacSha256] {
            let mut split_seed_out = [0u8; 47];
            let mut joined_seed_out = [0u8; 47];

            prf.plus(key, &[first, second], &mut split_seed_out)
                .expect("Split RFC 7296 seed MUST be accepted");
            prf.plus(key, &[b"seed-part-oneseed-part-two"], &mut joined_seed_out)
                .expect("Concatenated RFC 7296 seed MUST be accepted");

            assert_eq!(split_seed_out, joined_seed_out);
        }
    }

    #[test]
    fn rfc7296_sec2_13_prf_plus_accepts_255_blocks() {
        // RFC 7296, Section 2.13: The 255th PRF-output block is included.
        let mut sha1_out = [0u8; 20 * MAX_BLOCKS];
        let mut sha256_out = [0u8; PRF_MAX_LEN * MAX_BLOCKS];

        assert!(Prf::HmacSha1
            .plus(b"key", &[b"seed"], &mut sha1_out)
            .is_ok());
        assert!(Prf::HmacSha256
            .plus(b"key", &[b"seed"], &mut sha256_out)
            .is_ok());
    }

    #[test]
    fn rfc7296_sec2_13_prf_plus_rejects_more_than_255_blocks_unchanged() {
        // RFC 7296, Section 2.13: prf+ is undefined beyond 255 PRF-output blocks.
        let mut sha1_out = [0xa5; 20 * MAX_BLOCKS + 1];
        let mut sha256_out = [0xa5; PRF_MAX_LEN * MAX_BLOCKS + 1];

        assert_eq!(
            Prf::HmacSha1.plus(b"key", &[b"seed"], &mut sha1_out),
            Err(Error::TooLong)
        );
        assert_eq!(
            Prf::HmacSha256.plus(b"key", &[b"seed"], &mut sha256_out),
            Err(Error::TooLong)
        );
        assert!(sha1_out.iter().all(|&byte| byte == 0xa5));
        assert!(sha256_out.iter().all(|&byte| byte == 0xa5));
    }
}