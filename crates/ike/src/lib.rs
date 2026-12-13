//! IKEv2 initiator and responder logic, RFC 7296.
//!
//! Part 1, decisions over parsed bytes: which algorithms to offer and accept
//! (sections 2.7 and 3.3.6), traffic selector narrowing (section 2.9),
//! configuration values (section 2.19), identities (section 3.5) and the
//! retransmission schedule (section 2.4).
//!
//! Part 2, the exchanges: IKE_SA_INIT, IKE_AUTH, INFORMATIONAL and
//! CREATE_CHILD_SA, built on `ike-wire` and `ike-crypto`. No sockets, no
//! clock, no random source and no state of its own: the IKE SA and the
//! handshake objects belong to the caller, and so do the buffers.
//!
//! EAP methods, certificate validation and NAT detection are not here: the
//! caller runs `eap-mschapv2`, `cert-auth` and `nat` and passes the results
//! in as plain bytes.
#![no_std]
#![forbid(unsafe_code)]

pub mod accept;
pub mod auth;
pub mod child;
pub mod config;
mod emit;
pub mod identity;
pub mod info;
pub mod init;
pub mod offers;
pub mod protect;
pub mod random;
pub mod rekey;
pub mod retransmit;
pub mod sa;
pub mod select;
pub mod ts;
pub mod window;

pub use random::Random;
pub use sa::{IkeSa, Suite};
pub use window::Window;

/// Errors of policy decisions and exchanges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The message failed to parse (RFC 7296, section 2.21.2).
    Wire(ike_wire::Error),
    /// Key derivation, protection or Diffie-Hellman failed
    /// (RFC 7296, sections 2.13, 2.14 and 3.14).
    Crypto(ike_crypto::Error),
    /// The response does not hold exactly one proposal
    /// (RFC 7296, section 3.3.6).
    NotOne,
    /// The response chose something that was not offered
    /// (RFC 7296, section 3.3.6).
    NotOffered,
    /// A transform type is repeated in the chosen proposal
    /// (RFC 7296, section 3.3.6).
    Duplicate,
    /// A transform type or a configuration value that is needed is absent
    /// (RFC 7296, sections 3.3.6 and 3.15).
    Missing,
    /// The SPI of the chosen proposal has the wrong size
    /// (RFC 7296, section 3.3.1).
    SpiLength,
    /// A selector is wider than the request (RFC 7296, section 2.9).
    NotNarrowed,
    /// The output has no room for all results.
    TooMany,
    /// A configuration payload that is not a CFG_REPLY (RFC 7296,
    /// section 3.15).
    NotReply,
    /// A configuration attribute has the wrong size (RFC 7296,
    /// section 3.15.1).
    Attribute,
    /// The message does not belong to this IKE SA or exchange: SPIs, flags,
    /// exchange type or Message ID differ (RFC 7296, sections 2.2 and 3.1).
    BadHeader,
    /// The peer wants another Diffie-Hellman group: its number
    /// (RFC 7296, section 1.2; INVALID_KE_PAYLOAD, section 3.10.1).
    InvalidKe(u16),
    /// The peer answered with an error notification of this type
    /// (RFC 7296, section 3.10.1).
    Peer(u16),
    /// A payload the exchange needs is absent (RFC 7296, section 2.21).
    Incomplete,
    /// The AUTH payload does not match (RFC 7296, section 2.15).
    AuthFailed,
    /// An algorithm, a method or a group is not supported
    /// (RFC 7296, sections 2.7 and 3.8).
    Unsupported,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl From<ike_wire::Error> for Error {
    fn from(e: ike_wire::Error) -> Self {
        match e {
            ike_wire::Error::BufferTooSmall => Error::BufferTooSmall,
            e => Error::Wire(e),
        }
    }
}

impl From<ike_crypto::Error> for Error {
    fn from(e: ike_crypto::Error) -> Self {
        match e {
            ike_crypto::Error::BufferTooSmall => Error::BufferTooSmall,
            e => Error::Crypto(e),
        }
    }
}
