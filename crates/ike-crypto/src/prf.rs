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
    pub fn doit(self, key: &[u8], data: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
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
