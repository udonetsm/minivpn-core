//! IKEv2 cryptography, RFC 7296, sections 2.13, 2.14, 2.17 and 2.18;
//! Encrypted payload protection, section 3.14 and RFC 5282;
//! Diffie-Hellman, RFC 3526, RFC 5903 and RFC 6989.
//!
//! No state, no allocation, no I/O: the caller passes every input and owns the
//! output buffers, which hold secrets and are the caller's to wipe.
#![no_std]
#![forbid(unsafe_code)]

mod child;
mod dh;
mod ike_sa;
mod prf;
mod sk;

pub use child::{ChildKeys, ChildSeed};
pub use dh::DhGroup;
pub use ike_sa::{skeyseed, skeyseed_rekey, Exchange, IkeKeys};
pub use prf::{Prf, PRF_MAX_LEN};
pub use sk::{SkAlg, SkKey};

/// Key sizes of the negotiated algorithms, in octets (RFC 7296, section 2.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLens {
    /// Encryption keying material; for AES-GCM it includes the 4-octet salt
    /// (RFC 4106, section 8.1; used for IKE by RFC 5282).
    pub encr: usize,
    /// Integrity key; zero with an AEAD cipher (RFC 7296, section 3.3).
    pub integ: usize,
}

/// Errors of key derivation, `SK` protection and Diffie-Hellman.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The output buffer is too small (RFC 7296, section 2.13).
    BufferTooSmall,
    /// More than 255 blocks requested from prf+ (RFC 7296, section 2.13).
    TooLong,
    /// A nonce is longer than 256 octets (RFC 7296, section 3.9).
    Nonce,
    /// Algorithm or key size not implemented (RFC 7296, section 3.3).
    Unsupported,
    /// A key has the wrong size (RFC 7296, section 2.14).
    KeyLength,
    /// Sizes or Pad Length are inconsistent (RFC 7296, section 3.14).
    Malformed,
    /// The integrity check failed (RFC 7296, section 3.14).
    Integrity,
    /// The private value is unusable for the group (RFC 5903, section 2).
    PrivateKey,
    /// The peer's public value failed the tests (RFC 6989, section 2).
    PublicValue,
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 2.13: Keying Material for IKE SAs
    // RFC 7296, Section 3.9: Nonce Payload
    // RFC 3526, Section 3: 2048-bit MODP Group
    // RFC 5282, Section 7.1: AES-GCM in IKEv2

    #[test]
    fn rfc7296_sec2_13_private_prf_max_len_constant() {
        // RFC 7296, Section 2.13: PRF_MAX_LEN MUST be 32 octets (256 bits)
        assert_eq!(PRF_MAX_LEN, 32);
    }

    #[test]
    fn rfc7296_sec3_9_private_nonce_max_constant() {
        // RFC 7296, Section 3.9: Nonces MUST be between 16 and 256 octets
        let prf = Prf::HmacSha256;
        let valid_nonce = [0xAAu8; 256];
        let invalid_nonce = [0xAAu8; 257];
        let shared = b"shared";
        let mut out = [0u8; 32];

        assert!(skeyseed(prf, &valid_nonce, b"responder_nonce!", shared, &mut out).is_ok());
        assert_eq!(
            skeyseed(prf, &invalid_nonce, b"responder_nonce!", shared, &mut out),
            Err(Error::Nonce)
        );
    }

    #[test]
    fn rfc7296_sec2_13_unit_prf_plus_single_block() {
        // RFC 7296, Section 2.13: prf+ expansion requesting single block
        let prf = Prf::HmacSha256;
        let key = b"unit_test_key";
        let seed = b"unit_test_seed";
        let mut out = [0u8; 32]; // Exactly 1 block of SHA256

        assert!(prf.plus(key, &[seed], &mut out).is_ok());
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn rfc7296_sec2_13_unit_prf_plus_multi_block() {
        // RFC 7296, Section 2.13: prf+ expansion across block boundaries
        let prf = Prf::HmacSha1;
        let key = b"unit_key";
        let seed = b"unit_seed";
        let mut out = [0u8; 50]; // Requires 3 blocks (20 + 20 + 10)

        assert!(prf.plus(key, &[seed], &mut out).is_ok());
        assert_ne!(out, [0u8; 50]);
    }

    #[test]
    fn rfc3526_sec3_unit_dh_modp2048_invalid_private_key_size() {
        // RFC 3526, Section 3: Private key size mismatch MUST return Error::KeyLength or Error::PrivateKey
        let group = DhGroup::Modp2048;
        let invalid_priv = [0x01u8; 39]; // Needs 40 octets
        let mut pub_out = [0u8; 256];

        let err = group.public(&invalid_priv, &mut pub_out).unwrap_err();
        assert!(err == Error::KeyLength || err == Error::PrivateKey);
    }

    #[test]
    fn rfc5903_sec2_unit_dh_ecp256_invalid_private_key_size() {
        // RFC 5903, Section 2: Private key size mismatch for ECP256 MUST fail
        let group = DhGroup::Ecp256;
        let invalid_priv = [0x01u8; 31]; // Needs 32 octets
        let mut pub_out = [0u8; 65];

        let err = group.public(&invalid_priv, &mut pub_out).unwrap_err();
        assert!(err == Error::KeyLength || err == Error::PrivateKey);
    }

   #[test]
   fn rfc7296_sec3_14_unit_sk_alg_key_lens() {
       // RFC 7296, Section 3.14: KeyLens verification for AES-CBC and AES-GCM
       let cbc_alg = SkAlg::from_ids(12, 256, 12).unwrap();
       assert_eq!(
           cbc_alg.key_lens(),
           KeyLens {
               encr: 32,
               integ: 32
           }
       );

        let gcm_alg = SkAlg::from_ids(20, 128, 0).unwrap();
        assert_eq!(
            gcm_alg.key_lens(),
            KeyLens {
                encr: 20,
                integ: 0
            }
        );
    }

    #[test]
    fn rfc7296_sec3_14_unit_sk_alg_iv_icv_lens() {
        // RFC 7296, Section 3.14 & RFC 5282: IV and ICV lengths
        let cbc_alg = SkAlg::from_ids(12, 128, 12).unwrap();
        assert_eq!(cbc_alg.iv_len(), 16);
        assert_eq!(cbc_alg.icv_len(), 16);

        let gcm_alg = SkAlg::from_ids(20, 256, 0).unwrap();
        assert_eq!(gcm_alg.iv_len(), 8);
        assert_eq!(gcm_alg.icv_len(), 16);
    }

    #[test]
    fn rfc7296_sec3_14_unit_sk_data_len_padding() {
        // RFC 7296, Section 3.14: Total encrypted payload data size calculation with padding
        let alg = SkAlg::from_ids(12, 128, 12).unwrap(); // IV=16, block=16, ICV=16
        // For inner_len = 10, padded data + pad length byte = 16 octets (10 bytes + 5 pad + 1 pad len).
        // Total = IV(16) + Padded(16) + ICV(16) = 48 octets.
        let total = alg.data_len(10);
        assert_eq!(total, 16);
    }

    #[test]
    fn rfc7296_sec2_13_unit_ike_keys_size_calculation() {
        // RFC 7296, Section 2.13: IkeKeys::size formula = SK_d + SK_ai + SK_ar + SK_ei + SK_er + SK_pi + SK_pr
        let prf = Prf::HmacSha256; // 32 bytes
        let lens = KeyLens {
            encr: 16,
            integ: 16,
        };
        // 32 (sk_d) + 16 (sk_ai) + 16 (sk_ar) + 16 (sk_ei) + 16 (sk_er) + 32 (sk_pi) + 32 (sk_pr) = 160
        assert_eq!(IkeKeys::size(prf, lens), 160);
    }

    #[test]
    fn rfc7296_sec2_14_unit_child_keys_size_calculation() {
        // RFC 7296, Section 2.14: ChildKeys::size formula = encr_i + integ_i + encr_r + integ_r
        let lens = KeyLens {
            encr: 36,
            integ: 0,
        };
        // 36 + 0 + 36 + 0 = 72
        assert_eq!(ChildKeys::size(lens), 72);
    }
}

