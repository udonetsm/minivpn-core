//! Encrypted payload boundaries, RFC 7296, section 3.14.
//!
//! No cryptography: decryption, integrity check and padding belong to the
//! caller.
//!
//! `Sk::parse(msg, iv_len, icv_len)`
//! - takes: one whole IKE message; IV and checksum sizes of the negotiated
//!   algorithms.
//! - gives: the first inner payload type and the ranges of IV, ciphertext and
//!   checksum within `msg`.
//! - errors: those of the header and the payload chain; `Malformed` if there
//!   is no `SK` or it is too short.

use core::ops::Range;

use crate::{Error, Header, Payloads, HEADER_LEN, SK};

/// Layout of a message ending in `SK` (RFC 7296, section 3.14). All ranges
/// are offsets in the whole message.
///
/// The checksum covers `msg[..icv.start]` (section 3.14). For AEAD ciphers
/// the associated data is `msg[..iv.start]` (RFC 5282, section 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sk {
    /// Type of the first inner payload, zero if none (section 3.14).
    pub first: u8,
    /// Initialization Vector (section 3.14).
    pub iv: Range<usize>,
    /// Encrypted payloads, Padding and Pad Length (section 3.14).
    pub data: Range<usize>,
    /// Integrity Checksum Data (section 3.14).
    pub icv: Range<usize>,
}

impl Sk {
    /// Locates the parts of `SK` in `msg` (RFC 7296, section 3.14). Block
    /// alignment of the ciphertext depends on the cipher and is not checked.
    pub fn parse(msg: &[u8], iv_len: usize, icv_len: usize) -> Result<Sk, Error> {
        let header = Header::parse(msg)?;
        let mut found = None;
        // The whole chain is drained; it rejects octets after `SK`, so `SK`
        // ends the message (sections 2.21.2 and 3.14).
        for payload in Payloads::parse(header.next_payload, &msg[HEADER_LEN..]) {
            let payload = payload?;
            if payload.kind == SK {
                found = Some((payload.next, payload.data.len()));
            }
        }
        let (first, body) = found.ok_or(Error::Malformed)?;
        // Pad Length takes at least one octet (section 3.14).
        let data_len = body
            .checked_sub(iv_len)
            .and_then(|n| n.checked_sub(icv_len))
            .filter(|&n| n > 0)
            .ok_or(Error::Malformed)?;
        Ok(Sk::at(first, msg.len() - body, iv_len, data_len, icv_len))
    }

    /// Ranges of a body starting at `start`; the caller has checked that the
    /// sizes fit the message (RFC 7296, section 3.14).
    pub(crate) fn at(
        first: u8,
        start: usize,
        iv_len: usize,
        data_len: usize,
        icv_len: usize,
    ) -> Sk {
        let data = start + iv_len;
        let icv = data + data_len;
        Sk {
            first,
            iv: start..data,
            data: data..icv,
            icv: icv..icv + icv_len,
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.14: Unit tests for internal Sk::at helper in ike-wire/src/sk.rs

    #[test]
    fn rfc7296_sec3_14_private_sk_at_range_calculation_typical() {
        // RFC 7296, Section 3.14: Calculate ranges for CBC mode (iv_len = 16, data_len = 32, icv_len = 12)
        let sk = Sk::at(33, 32, 16, 32, 12);
        assert_eq!(sk.first, 33);
        assert_eq!(sk.iv, 32..48);
        assert_eq!(sk.data, 48..80);
        assert_eq!(sk.icv, 80..92);
    }

    #[test]
    fn rfc7296_sec3_14_private_sk_at_range_calculation_gcm() {
        // RFC 5282, Section 3: Calculate ranges for AEAD/GCM mode (iv_len = 8, data_len = 20, icv_len = 16)
        let sk = Sk::at(34, 32, 8, 20, 16);
        assert_eq!(sk.first, 34);
        assert_eq!(sk.iv, 32..40);
        assert_eq!(sk.data, 40..60);
        assert_eq!(sk.icv, 60..76);
    }

    #[test]
    fn rfc7296_sec3_14_private_sk_at_zero_start_offset() {
        // RFC 7296, Section 3.14: Sk::at starting at offset 0
        let sk = Sk::at(0, 0, 16, 16, 12);
        assert_eq!(sk.first, 0);
        assert_eq!(sk.iv, 0..16);
        assert_eq!(sk.data, 16..32);
        assert_eq!(sk.icv, 32..44);
    }

    #[test]
    fn rfc7296_sec3_14_private_sk_at_large_offsets() {
        // RFC 7296, Section 3.14: Sk::at with large payload offsets
        let sk = Sk::at(40, 1000, 16, 256, 16);
        assert_eq!(sk.first, 40);
        assert_eq!(sk.iv, 1000..1016);
        assert_eq!(sk.data, 1016..1272);
        assert_eq!(sk.icv, 1272..1288);
    }
}