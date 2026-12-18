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

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;
    use crate::der::{self, Reader};
    use crate::name::{self, Host};
    use crate::x509::Cert;

    fn enc(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() <= 255 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    // --- DER Module Unit Tests (der.rs) ---

    // RFC 5280, Section 4.1: DER Parsing Short Form Length
    #[test]
    fn rfc5280_sec4_1_der_take_short_length() {
        let input = [der::INTEGER, 0x02, 0x01, 0x05];
        let (tlv, rest) = der::take(&input).unwrap();
        assert_eq!(tlv.tag, der::INTEGER);
        assert_eq!(tlv.value, &[0x01, 0x05]);
        assert_eq!(tlv.whole, &input);
        assert!(rest.is_empty());
    }

    // RFC 5280, Section 4.1: DER Parsing Long Form Length
    #[test]
    fn rfc5280_sec4_1_der_take_long_length() {
        let val = std::vec::from_elem(0xaa, 130);
        let mut input = std::vec![der::OCTET_STRING, 0x81, 130];
        input.extend_from_slice(&val);

        let (tlv, rest) = der::take(&input).unwrap();
        assert_eq!(tlv.tag, der::OCTET_STRING);
        assert_eq!(tlv.value.len(), 130);
        assert!(rest.is_empty());
    }

    // RFC 5280, Section 4.1: High-Tag-Number Form Malformed Error
    #[test]
    fn rfc5280_sec4_1_der_take_high_tag_negative() {
        let input = [0x1f, 0x01, 0x00];
        assert!(matches!(der::take(&input), Err(Error::Malformed)));    }


    // RFC 5280, Section 4.1: Indefinite Length Form Malformed Error
    #[test]
    fn rfc5280_sec4_1_der_take_indefinite_length_negative() {
        let input = [der::SEQUENCE, 0x80, 0x00, 0x00];
        assert!(matches!(der::take(&input), Err(Error::Malformed)));    }

    // RFC 5280, Section 4.1: DER Length Prefix > 4 Octets Malformed Error
    #[test]
    fn rfc5280_sec4_1_der_take_length_too_large_negative() {
        let input = [der::OCTET_STRING, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert!(matches!(der::take(&input), Err(Error::Malformed)));    }

    // RFC 5280, Section 4.1: DER Truncated Value Malformed Error
    #[test]
    fn rfc5280_sec4_1_der_take_truncated_value_negative() {
        let input = [der::INTEGER, 0x05, 0x01, 0x02];
        assert!(matches!(der::take(&input), Err(Error::Malformed)));    }

    // RFC 5280, Section 4.1: Reader Expect Matching Tag
    #[test]
    fn rfc5280_sec4_1_der_reader_expect_matching_tag() {
        let data = [der::INTEGER, 0x01, 0x01];
        let mut r = Reader::new(&data);
        let tlv = r.expect(der::INTEGER).unwrap();
        assert_eq!(tlv.value, &[0x01]);
    }

    // RFC 5280, Section 4.1: Reader Expect Tag Mismatch Error
    #[test]
    fn rfc5280_sec4_1_der_reader_expect_tag_mismatch_negative() {
        let data = [der::OCTET_STRING, 0x01, 0x01];
        let mut r = Reader::new(&data);
        assert!(matches!(r.expect(der::INTEGER), Err(Error::Malformed)));
    }
    // RFC 5280, Section 4.1: Reader Optional Tag
    #[test]
    fn rfc5280_sec4_1_der_reader_optional() {
        let data = [der::INTEGER, 0x01, 0x01];
        let mut r = Reader::new(&data);
        assert!(r.optional(der::OCTET_STRING).unwrap().is_none());
        assert!(r.optional(der::INTEGER).unwrap().is_some());
    }

    // RFC 5280, Section 4.1: Reader Finish Remaining Data Error
    #[test]
    fn rfc5280_sec4_1_der_reader_finish() {
        let data = [der::INTEGER, 0x01, 0x01];
        let r = Reader::new(&data);
        assert_eq!(r.finish(), Err(Error::Malformed));
    }

    // RFC 5280, Section 4.1: Small Uint Parsing Positive
    #[test]
    fn rfc5280_sec4_1_der_small_uint_positive() {
        let bytes = enc(der::INTEGER, &[0x00, 0x01, 0x00]);
        let (tlv, _) = der::take(&bytes).unwrap();
        assert_eq!(der::small_uint(&tlv).unwrap(), 256);
    }

    // RFC 5280, Section 4.1: Small Uint Parsing Negative (MSB Set / Overflow)
    #[test]
    fn rfc5280_sec4_1_der_small_uint_negative() {
        // Negative integer (MSB set)
        let bytes_neg = enc(der::INTEGER, &[0x80]);
        let (tlv_neg, _) = der::take(&bytes_neg).unwrap();
        assert_eq!(der::small_uint(&tlv_neg), Err(Error::Malformed));

        // Overflow > 4 bytes
        let bytes_overflow = enc(der::INTEGER, &[0x01, 0x02, 0x03, 0x04, 0x05]);
        let (tlv_overflow, _) = der::take(&bytes_overflow).unwrap();
        assert_eq!(der::small_uint(&tlv_overflow), Err(Error::Malformed));
    }

    // --- Server Name Checking Unit Tests (name.rs) ---

    // RFC 6125, Section 6.4.3: DNS Matching Case Insensitive Exact Match
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_exact_case_insensitive() {
        let cert_der = make_cert_with_san_dns("vpn.EXAMPLE.com");
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(name::matches(&cert, Host::Dns(b"VPN.example.COM")).unwrap());
        assert!(!name::matches(&cert, Host::Dns(b"other.com")).unwrap());
    }

    // RFC 6125, Section 6.4.3: DNS Wildcard Leftmost Label Matching
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_leftmost_label() {
        let cert_der = make_cert_with_san_dns("*.example.com");
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(name::matches(&cert, Host::Dns(b"sub.example.com")).unwrap());
        assert!(name::matches(&cert, Host::Dns(b"FOO.EXAMPLE.COM")).unwrap());
    }

    // RFC 6125, Section 6.4.3: DNS Wildcard Multiple Labels Negative
    // "Wildcard *.example.com MUST NOT match multi-level domain a.b.example.com"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_multiple_labels_negative() {
        let cert_der = make_cert_with_san_dns("*.example.com");
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(!name::matches(&cert, Host::Dns(b"a.b.example.com")).unwrap());
    }

    // RFC 6125, Section 6.4.3: DNS Wildcard Bare Domain Negative
    // "Wildcard *.example.com MUST NOT match bare domain example.com"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_bare_domain_negative() {
        let cert_der = make_cert_with_san_dns("*.example.com");
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(!name::matches(&cert, Host::Dns(b"example.com")).unwrap());
    }

    // RFC 6125, Section 6.4.3: Invalid Wildcard Position Negative
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_invalid_wildcard_position_negative() {
        let cert_der = make_cert_with_san_dns("foo.*.example.com");
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(!name::matches(&cert, Host::Dns(b"foo.bar.example.com")).unwrap());
    }

    // --- Time & Calendar Utilities (x509.rs) ---

    // RFC 5280, Section 4.1.2.5: UTCTime 20xx Century Parsing
    #[test]
    fn rfc5280_sec4_1_2_5_utctime_parsing_20xx() {
        let cert_der = make_cert_with_time(b"230515120000Z", b"300101000000Z");
        let cert = Cert::parse(&cert_der).unwrap();
        // 2023-05-15 12:00:00 UTC = 1684152000
        assert_eq!(cert.not_before, 1684152000);
    }

    // RFC 5280, Section 4.1.2.5: UTCTime 19xx Century Parsing (Years 50..99)
    #[test]
    fn rfc5280_sec4_1_2_5_utctime_parsing_19xx() {
        let cert_der = make_cert_with_time(b"991231235959Z", b"300101000000Z");
        let cert = Cert::parse(&cert_der).unwrap();
        // 1999-12-31 23:59:59 UTC = 946684799
        assert_eq!(cert.not_before, 946684799);
    }

    // RFC 5280, Section 4.1.2.5: Time Invalid Format Error
    #[test]
    fn rfc5280_sec4_1_2_5_time_invalid_format_negative() {
        // Missing 'Z' at suffix
        let cert_der = make_cert_with_time(b"230515120000X", b"300101000000Z");
        assert!(matches!(Cert::parse(&cert_der), Err(Error::Malformed)));    }

    // --- Certificate Parsing & Constraints (x509.rs / chain.rs) ---

    // RFC 5280, Section 4.1: Certificate Parsing Trailing Octets Error
    #[test]
    fn rfc5280_sec4_1_cert_parse_trailing_octets_negative() {
        let mut cert_der = make_cert_with_san_dns("example.com");
        cert_der.push(0x00);
        assert!(matches!(Cert::parse(&cert_der), Err(Error::Malformed)));    }

    // RFC 5280, Section 4.1.1.2: Certificate Mismatched Signature Algorithm Identifier Error
    #[test]
    fn rfc5280_sec4_1_cert_parse_mismatched_sig_alg_negative() {
        let sig_alg1 = enc(0x30, &enc(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let sig_alg2 = enc(0x30, &enc(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]));

        let tbs = enc(0x30, &[
            enc(0xa0, &enc(0x02, &[0x02])),
            enc(0x02, &[0x01]),
            sig_alg1,
            enc(0x30, &[]),
            enc(0x30, &[enc(0x17, b"200101000000Z"), enc(0x17, b"300101000000Z")].concat()),
            enc(0x30, &[]),
            enc(0x30, &[sig_alg2.clone(), enc(0x03, &[0x00, 0x01])].concat()),
        ].concat());

        let outer = enc(0x30, &[tbs, sig_alg2, enc(0x03, &[0x00, 0x00])].concat());
        assert!(matches!(Cert::parse(&outer), Err(Error::Malformed)));    }

    // RFC 5280, Section 4.2: Critical Unknown Extension Error
    #[test]
    fn rfc5280_sec4_2_check_critical_unknown_extension_negative() {
        let unknown_critical_ext = enc(0x30, &[
            enc(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x99]), // Unknown OID
            enc(0x01, &[0xff]),                              // Critical = TRUE
            enc(0x04, &[0x01, 0x02]),
        ].concat());

        let cert_der = make_cert_with_raw_extension(&unknown_critical_ext);
        let cert = Cert::parse(&cert_der).unwrap();
        assert_eq!(cert.check_critical(), Err(Error::UnsupportedCritical));
    }

    // RFC 5280, Section 4.2.1.9: BasicConstraints CA and Path Length Parsing
    #[test]
    fn rfc5280_sec4_2_1_9_basic_constraints_ca_and_pathlen() {
        let bc_val = enc(0x30, &[enc(0x01, &[0xff]), enc(0x02, &[0x02])].concat());
        let bc_ext = enc(0x30, &[enc(0x06, &[0x55, 0x1d, 0x13]), enc(0x04, &bc_val)].concat());

        let cert_der = make_cert_with_raw_extension(&bc_ext);
        let cert = Cert::parse(&cert_der).unwrap();
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert!(bc.ca);
        assert_eq!(bc.path_len, Some(2));
    }

    // RFC 5280, Section 4.2.1.3: KeyUsage may_sign_certs Check
    #[test]
    fn rfc5280_sec4_2_1_3_may_sign_certs_key_usage() {
        // Bit 5 (keyCertSign) set: byte value 0x04 (1 << (7-5))
        let ku_val = enc(0x03, &[0x00, 0x04]);
        let ku_ext = enc(0x30, &[enc(0x06, &[0x55, 0x1d, 0x0f]), enc(0x04, &ku_val)].concat());
        let cert_der = make_cert_with_raw_extension(&ku_ext);
        let cert = Cert::parse(&cert_der).unwrap();
        assert!(cert.may_sign_certs().unwrap());

        // Bit 5 unset: byte value 0x80 (digitalSignature only)
        let ku_val2 = enc(0x03, &[0x00, 0x80]);
        let ku_ext2 = enc(0x30, &[enc(0x06, &[0x55, 0x1d, 0x0f]), enc(0x04, &ku_val2)].concat());
        let cert_der2 = make_cert_with_raw_extension(&ku_ext2);
        let cert2 = Cert::parse(&cert_der2).unwrap();
        assert!(!cert2.may_sign_certs().unwrap());
    }

    // Helper functions for unit test certificate generation
    fn make_cert_with_san_dns(dns: &str) -> Vec<u8> {
        let san_val = enc(0x30, &enc(0x82, dns.as_bytes()));
        let ext_san = enc(0x30, &[enc(0x06, &[0x55, 0x1d, 0x11]), enc(0x04, &san_val)].concat());
        make_cert_with_raw_extension(&ext_san)
    }

    fn make_cert_with_time(not_before: &[u8], not_after: &[u8]) -> Vec<u8> {
        let sig_alg = enc(0x30, &enc(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let serial = enc(0x02, &[0x01]);
        let issuer = enc(0x30, &[]);
        let validity = enc(0x30, &[enc(0x17, not_before), enc(0x17, not_after)].concat());
        let subject = enc(0x30, &[]);
        let spki = enc(0x30, &[sig_alg.clone(), enc(0x03, &[0x00, 0x01])].concat());

        let tbs = enc(0x30, &[serial, sig_alg.clone(), issuer, validity, subject, spki].concat());
        enc(0x30, &[tbs, sig_alg, enc(0x03, &[0x00, 0x00])].concat())
    }

    fn make_cert_with_raw_extension(ext_der: &[u8]) -> Vec<u8> {
        let sig_alg = enc(0x30, &enc(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let serial = enc(0x02, &[0x01]);
        let issuer = enc(0x30, &[]);
        let validity = enc(0x30, &[enc(0x17, b"200101000000Z"), enc(0x17, b"300101000000Z")].concat());
        let subject = enc(0x30, &[]);
        let spki = enc(0x30, &[sig_alg.clone(), enc(0x03, &[0x00, 0x01])].concat());
        let exts = enc(0xa3, &enc(0x30, ext_der));

        let tbs = enc(0x30, &[
            enc(0xa0, &enc(0x02, &[0x02])),
            serial, sig_alg.clone(), issuer, validity, subject, spki, exts,
        ].concat());
        enc(0x30, &[tbs, sig_alg, enc(0x03, &[0x00, 0x00])].concat())
    }
}
