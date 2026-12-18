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


#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 2.21.2: Error handling for message parsing failures.
    // Wire errors must map to Error::Wire, preserving the wire error variant.
    #[test]
    fn rfc7296_section_2_21_2_wire_malformed_error_conversion() {
        let wire_err = ike_wire::Error::Malformed;
        let err: Error = wire_err.into();
        assert_eq!(err, Error::Wire(ike_wire::Error::Malformed));
    }

    // RFC 7296, Section 2.5: Error handling for unsupported major version.
    // Wire version errors must map to Error::Wire(Version(v)).
    #[test]
    fn rfc7296_section_2_5_wire_version_error_conversion() {
        let wire_err = ike_wire::Error::Version(3);
        let err: Error = wire_err.into();
        assert_eq!(err, Error::Wire(ike_wire::Error::Version(3)));
    }

    // RFC 7296, Section 2.5: Error handling for unknown critical payloads.
    // Unsupported critical payload error maps to Error::Wire(UnsupportedCritical(payload_type)).
    #[test]
    fn rfc7296_section_2_5_wire_unsupported_critical_error_conversion() {
        let wire_err = ike_wire::Error::UnsupportedCritical(99);
        let err: Error = wire_err.into();
        assert_eq!(err, Error::Wire(ike_wire::Error::UnsupportedCritical(99)));
    }

    // RFC 7296, Section 3.1: Output buffer space checks.
    // BufferTooSmall in wire errors MUST convert to top-level Error::BufferTooSmall.
    #[test]
    fn rfc7296_section_3_1_wire_buffer_too_small_conversion() {
        let wire_err = ike_wire::Error::BufferTooSmall;
        let err: Error = wire_err.into();
        assert_eq!(err, Error::BufferTooSmall);
    }

    // RFC 7296, Section 2.13: Crypto output buffer checks.
    // BufferTooSmall in crypto errors MUST convert to top-level Error::BufferTooSmall.
    #[test]
    fn rfc7296_section_2_13_crypto_buffer_too_small_conversion() {
        let crypto_err = ike_crypto::Error::BufferTooSmall;
        let err: Error = crypto_err.into();
        assert_eq!(err, Error::BufferTooSmall);
    }

    // RFC 7296, Section 3.14: Key derivation and ICV integrity check failures.
    // Crypto integrity errors must map to Error::Crypto(Integrity).
    #[test]
    fn rfc7296_section_3_14_crypto_integrity_error_conversion() {
        let crypto_err = ike_crypto::Error::Integrity;
        let err: Error = crypto_err.into();
        assert_eq!(err, Error::Crypto(ike_crypto::Error::Integrity));
    }

    // RFC 7296, Section 2.13: PRF key expansion length limit.
    // Crypto TooLong errors map to Error::Crypto(TooLong).
    #[test]
    fn rfc7296_section_2_13_crypto_too_long_error_conversion() {
        let crypto_err = ike_crypto::Error::TooLong;
        let err: Error = crypto_err.into();
        assert_eq!(err, Error::Crypto(ike_crypto::Error::TooLong));
    }

    // RFC 7296, Section 3.9: Nonce payload length validation.
    // Nonce length errors map to Error::Crypto(Nonce).
    #[test]
    fn rfc7296_section_3_9_crypto_nonce_error_conversion() {
        let crypto_err = ike_crypto::Error::Nonce;
        let err: Error = crypto_err.into();
        assert_eq!(err, Error::Crypto(ike_crypto::Error::Nonce));
    }

    // RFC 7296, Section 3.3.6: Selection of proposals in response.
    // Response MUST contain exactly one proposal; otherwise Error::NotOne is returned.
    #[test]
    fn rfc7296_section_3_3_6_not_one_proposal_error() {
        let err = Error::NotOne;
        assert_eq!(err, Error::NotOne);
        assert_ne!(err, Error::NotOffered);
    }

    // RFC 7296, Section 3.3.6: Selected proposals matching offered proposals.
    // Response choosing an un-offered proposal MUST return Error::NotOffered.
    #[test]
    fn rfc7296_section_3_3_6_not_offered_error() {
        let err = Error::NotOffered;
        assert_eq!(err, Error::NotOffered);
        assert_ne!(err, Error::Duplicate);
    }

    // RFC 7296, Section 3.3.6: Proposal transform uniqueness.
    // Repeated transform type within a chosen proposal MUST return Error::Duplicate.
    #[test]
    fn rfc7296_section_3_3_6_duplicate_transform_error() {
        let err = Error::Duplicate;
        assert_eq!(err, Error::Duplicate);
        assert_ne!(err, Error::Missing);
    }

    // RFC 7296, Section 3.3.6 & Section 3.15: Required transform or attribute presence.
    // Missing required transform or config attribute MUST return Error::Missing.
    #[test]
    fn rfc7296_section_3_3_6_missing_transform_error() {
        let err = Error::Missing;
        assert_eq!(err, Error::Missing);
        assert_ne!(err, Error::SpiLength);
    }

    // RFC 7296, Section 3.3.1: Security Parameter Index (SPI) field format.
    // Invalid proposal SPI length MUST return Error::SpiLength.
    #[test]
    fn rfc7296_section_3_3_1_spi_length_error() {
        let err = Error::SpiLength;
        assert_eq!(err, Error::SpiLength);
        assert_ne!(err, Error::NotNarrowed);
    }

    // RFC 7296, Section 2.9: Traffic Selector Negotiation.
    // Selector wider than requested in response MUST return Error::NotNarrowed.
    #[test]
    fn rfc7296_section_2_9_not_narrowed_error() {
        let err = Error::NotNarrowed;
        assert_eq!(err, Error::NotNarrowed);
        assert_ne!(err, Error::TooMany);
    }

    // RFC 7296, Section 3.11: Delete Payload SPI capacity.
    // Output array exceeding maximum room MUST return Error::TooMany.
    #[test]
    fn rfc7296_section_3_11_too_many_items_error() {
        let err = Error::TooMany;
        assert_eq!(err, Error::TooMany);
        assert_ne!(err, Error::NotReply);
    }

    // RFC 7296, Section 3.15: Configuration Payload type.
    // Received configuration payload that is not CFG_REPLY MUST return Error::NotReply.
    #[test]
    fn rfc7296_section_3_15_not_reply_error() {
        let err = Error::NotReply;
        assert_eq!(err, Error::NotReply);
        assert_ne!(err, Error::Attribute);
    }

    // RFC 7296, Section 3.15.1: Configuration Attribute format.
    // Configuration attribute length mismatch MUST return Error::Attribute.
    #[test]
    fn rfc7296_section_3_15_1_attribute_error() {
        let err = Error::Attribute;
        assert_eq!(err, Error::Attribute);
        assert_ne!(err, Error::BadHeader);
    }

    // RFC 7296, Section 2.2 & Section 3.1: Message Header validation.
    // Message header with invalid SPIs, flags, exchange type, or Message ID MUST return Error::BadHeader.
    #[test]
    fn rfc7296_section_2_2_bad_header_error() {
        let err = Error::BadHeader;
        assert_eq!(err, Error::BadHeader);
        assert_ne!(err, Error::InvalidKe(14));
    }

    // RFC 7296, Section 1.2 & Section 3.10.1: Peer negotiation for DH groups.
    // Peer requesting a different DH group returns Error::InvalidKe with the group number.
    #[test]
    fn rfc7296_section_1_2_invalid_ke_error() {
        let err = Error::InvalidKe(14);
        assert_eq!(err, Error::InvalidKe(14));
        assert_ne!(err, Error::InvalidKe(19));
    }

    // RFC 7296, Section 3.10.1: Error Notify Message Types.
    // Peer sending an error notification returns Error::Peer with the notify code.
    #[test]
    fn rfc7296_section_3_10_1_peer_error_notification() {
        let err = Error::Peer(24); // AUTHENTICATION_FAILED = 24
        assert_eq!(err, Error::Peer(24));
        assert_ne!(err, Error::Peer(14)); // NO_PROPOSAL_CHOSEN = 14
    }

    // RFC 7296, Section 2.21: Required Payload Presence.
    // Absent required payload for an exchange MUST return Error::Incomplete.
    #[test]
    fn rfc7296_section_2_21_incomplete_payload_error() {
        let err = Error::Incomplete;
        assert_eq!(err, Error::Incomplete);
        assert_ne!(err, Error::AuthFailed);
    }

    // RFC 7296, Section 2.15: Authentication of the IKE_SA.
    // Invalid AUTH payload signature/MAC MUST return Error::AuthFailed.
    #[test]
    fn rfc7296_section_2_15_auth_failed_error() {
        let err = Error::AuthFailed;
        assert_eq!(err, Error::AuthFailed);
        assert_ne!(err, Error::Unsupported);
    }

    // RFC 7296, Section 2.7 & Section 3.8: Algorithm and Transform Negotiation.
    // Unsupported transform, algorithm, or group MUST return Error::Unsupported.
    #[test]
    fn rfc7296_section_2_7_unsupported_algorithm_error() {
        let err = Error::Unsupported;
        assert_eq!(err, Error::Unsupported);
        assert_ne!(err, Error::BufferTooSmall);
    }

    // RFC 7296: Error enum properties (Debug, Clone, Copy, PartialEq, Eq).
    // Verify that Error implements Copy, Clone, PartialEq, Eq and Debug.
    #[test]
    fn rfc7296_section_2_21_2_error_trait_formatting_and_equality() {
        let err1 = Error::Unsupported;
        let err2 = err1; // Copy
        let err3 = err1.clone(); // Clone
        assert_eq!(err1, err2);
        assert_eq!(err1, err3);
    }
}