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
