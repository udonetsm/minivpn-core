//! IKEv2 wire format, RFC 7296, section 3.
//!
//! Bytes only: no cryptography, no sockets, no exchange state. The four zero
//! octets used on UDP port 4500 (section 3.1) are removed by the caller.
#![no_std]
#![forbid(unsafe_code)]

mod build;
mod header;
mod payload;
mod sk;

// Payload bodies (RFC 7296, section 3); each depends only on `Error`.
pub mod auth;
pub mod cert;
pub mod cp;
pub mod delete;
pub mod eap;
pub mod id;
pub mod ke;
pub mod nonce;
pub mod notify;
pub mod sa;
pub mod ts;

pub use build::{Builder, Chain};
pub use header::{Header, HEADER_LEN};
pub use payload::{Payload, Payloads, SK};
pub use sk::Sk;

/// Errors of IKE message parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A length is inconsistent with the data (RFC 7296, sections 3.1, 3.2).
    Malformed,
    /// Unsupported major version, carried here (RFC 7296, section 2.5).
    Version(u8),
    /// Unknown payload type with the critical bit set; the type is the
    /// notification data (RFC 7296, section 2.5).
    UnsupportedCritical(u8),
    /// The output buffer cannot hold the message (RFC 7296, section 3.1).
    BufferTooSmall,
}
