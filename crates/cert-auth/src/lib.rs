//! Certificate authentication of the IKE responder: the AUTH structure of
//! RFC 7427, the octets it signs (RFC 7296, section 2.15), the certificate
//! path (RFC 5280, section 6.1) and the server name (RFC 6125, section 6.4).
//!
//! Bytes only: no clock, no trust store, no signature primitives. The caller
//! passes the time, the trusted certificates and a `Verifier`, so every
//! operating system can use its own public-key code.
#![no_std]
#![forbid(unsafe_code)]

mod chain;
mod der;
mod name;
mod sig;
mod x509;

pub use chain::{verify_chain, Leaf};
pub use name::Host;
pub use sig::{verify_auth, Hash, SigAlg, Signature, SignedOctets, Verifier, HASH_ALGORITHMS};

/// Errors of certificate authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A DER structure is truncated or inconsistent (RFC 5280, section 4.1).
    Malformed,
    /// The AUTH Method is neither RSA Digital Signature nor Digital
    /// Signature (RFC 7296, section 3.8).
    UnsupportedMethod,
    /// The signature algorithm is not known (RFC 7427, section 3).
    UnsupportedAlgorithm,
    /// An unknown critical extension (RFC 5280, section 4.2).
    UnsupportedCritical,
    /// No certificate was given (RFC 7296, section 3.6).
    Empty,
    /// More certificates than this module orders (RFC 5280, section 6.1).
    TooMany,
    /// The current time is before notBefore (RFC 5280, section 6.1.3).
    NotYetValid,
    /// The current time is after notAfter (RFC 5280, section 6.1.3).
    Expired,
    /// No issuer of a certificate is among the trusted ones
    /// (RFC 5280, section 6.1.3).
    UntrustedIssuer,
    /// An issuer is not a CA or may not sign certificates
    /// (RFC 5280, section 6.1.4).
    NotCa,
    /// The path is longer than pathLenConstraint allows
    /// (RFC 5280, section 6.1.4).
    PathLength,
    /// A signature does not verify.
    BadSignature,
    /// The server name is not in the certificate (RFC 6125, section 6.4).
    NameMismatch,
}
