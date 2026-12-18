//! Certification path, RFC 5280, section 6.1, in the subset of a client that
//! trusts a given set of CAs: signatures, validity, basicConstraints,
//! keyUsage and the server name. Revocation is not checked.

use crate::name::{self, Host};
use crate::sig::{SigAlg, Verifier};
use crate::x509::Cert;
use crate::Error;

/// Certificates the module orders: one bit each in a `u16`.
const MAX_CHAIN: usize = 16;

/// The validated end-entity certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// SubjectPublicKeyInfo with its header: the key that checks AUTH
    /// (RFC 7296, section 3.6).
    pub spki: &'a [u8],
}

/// Validates the certificates of a CERT payload sequence.
///
/// - `chain`: DER certificates as received; the first one is the end-entity
///   certificate (RFC 7296, section 3.6), the others are in any order.
/// - `anchors`: DER certificates the caller trusts. A chain whose first
///   certificate is one of them is accepted as pinned.
/// - `now`: seconds since 1970-01-01T00:00:00Z.
/// - `host`: the name of the server (RFC 6125, section 6.4).
///
/// Names are compared as encoded octets and self-issued certificates count
/// toward pathLenConstraint, both stricter than RFC 5280, sections 6.1.4 and
/// 7.1. Trust anchors are not checked for validity (section 6.1.1).
pub fn verify_chain<'a>(
    chain: &[&'a [u8]],
    anchors: &[&[u8]],
    now: i64,
    host: Host,
    verifier: &dyn Verifier,
) -> Result<Leaf<'a>, Error> {
    let first = *chain.first().ok_or(Error::Empty)?;
    if chain.len() > MAX_CHAIN {
        return Err(Error::TooMany);
    }
    let leaf = Cert::parse(first)?;
    leaf.check_critical()?;
    leaf.check_time(now)?;
    if !anchors.contains(&first) {
        build_path(&leaf, chain, anchors, now, verifier)?;
    }
    if !name::matches(&leaf, host)? {
        return Err(Error::NameMismatch);
    }
    Ok(Leaf { spki: leaf.spki })
}

/// Walks from the end-entity certificate up to a trusted one
/// (RFC 5280, section 6.1.3).
fn build_path(
    leaf: &Cert,
    chain: &[&[u8]],
    anchors: &[&[u8]],
    now: i64,
    verifier: &dyn Verifier,
) -> Result<(), Error> {
    // Bit i is set once chain[i] is on the path; chain[0] is the leaf.
    let mut used: u16 = 1;
    let mut current = *leaf;
    // Intermediate CAs between the leaf and the candidate issuer.
    let mut below: u32 = 0;
    loop {
        let mut last = Error::UntrustedIssuer;
        for der in anchors {
            let Ok(anchor) = Cert::parse(der) else {
                continue;
            };
            if anchor.subject != current.issuer {
                continue;
            }
            match signed_by(&current, &anchor, verifier) {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        let mut next = None;
        for (i, der) in chain.iter().enumerate().skip(1) {
            if used & (1 << i) != 0 {
                continue;
            }
            let Ok(ca) = Cert::parse(der) else { continue };
            if ca.subject != current.issuer {
                continue;
            }
            match check_ca(&current, &ca, below, now, verifier) {
                Ok(()) => {
                    next = Some((i, ca));
                    break;
                }
                Err(e) => last = e,
            }
        }
        let Some((i, ca)) = next else {
            return Err(last);
        };
        used |= 1 << i;
        below += 1;
        current = ca;
    }
}

/// An intermediate CA: valid, allowed to sign certificates, within its path
/// length, and its signature on `child` verifies
/// (RFC 5280, section 6.1.3 and 6.1.4 (k), (l), (m), (n)).
fn check_ca(
    child: &Cert,
    ca: &Cert,
    below: u32,
    now: i64,
    verifier: &dyn Verifier,
) -> Result<(), Error> {
    ca.check_critical()?;
    ca.check_time(now)?;
    let constraints = ca.basic_constraints()?.ok_or(Error::NotCa)?;
    if !constraints.ca || !ca.may_sign_certs()? {
        return Err(Error::NotCa);
    }
    if constraints.path_len.is_some_and(|max| below > max) {
        return Err(Error::PathLength);
    }
    signed_by(child, ca, verifier)
}

/// The signature of `child` verifies with the key of `issuer`
/// (RFC 5280, section 6.1.3 (a)(1)).
fn signed_by(child: &Cert, issuer: &Cert, verifier: &dyn Verifier) -> Result<(), Error> {
    let alg = SigAlg::from_algorithm_identifier(child.sig_alg)?;
    if verifier.verify(alg, issuer.spki, &[child.tbs], child.signature) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    struct DummyVerifier {
        valid: bool,
    }

    impl Verifier for DummyVerifier {
        fn verify(&self, _alg: SigAlg, _spki: &[u8], _message: &[&[u8]], _signature: &[u8]) -> bool {
            self.valid
        }
    }

    fn enc_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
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

    fn make_cert_helper(
        subject_cn: &str,
        issuer_cn: &str,
        not_before_utc: &[u8],
        not_after_utc: &[u8],
        basic_constraints: Option<(bool, Option<u8>)>,
        key_usage_cert_sign: bool,
    ) -> Vec<u8> {
        let sig_alg_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let sig_alg = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_oid));
        let serial = enc_tlv(0x02, &[0x01]);

        let issuer = enc_tlv(
            0x30,
            &enc_tlv(
                0x31,
                &enc_tlv(
                    0x30,
                    &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, issuer_cn.as_bytes()).as_slice()].concat(),
                ),
            ),
        );
        let subject = enc_tlv(
            0x30,
            &enc_tlv(
                0x31,
                &enc_tlv(
                    0x30,
                    &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, subject_cn.as_bytes()).as_slice()].concat(),
                ),
            ),
        );
        let validity = enc_tlv(
            0x30,
            &[enc_tlv(0x17, not_before_utc), enc_tlv(0x17, not_after_utc)].concat(),
        );
        let spki = enc_tlv(
            0x30,
            &[sig_alg.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02, 0x03])].concat(),
        );

        let mut extensions_vec = Vec::new();

        if let Some((ca, path_len)) = basic_constraints {
            let mut bc_parts = Vec::new();
            if ca {
                bc_parts.extend_from_slice(&enc_tlv(0x01, &[0xff]));
            } else {
                bc_parts.extend_from_slice(&enc_tlv(0x01, &[0x00]));
            }
            if let Some(pl) = path_len {
                bc_parts.extend_from_slice(&enc_tlv(0x02, &[pl]));
            }
            let bc_val = enc_tlv(0x30, &bc_parts);
            let ext_bc = enc_tlv(
                0x30,
                &[enc_tlv(0x06, &[0x55, 0x1d, 0x13]), enc_tlv(0x04, &bc_val)].concat(),
            );
            extensions_vec.extend_from_slice(&ext_bc);
        }

        if key_usage_cert_sign {
            let ku_val = enc_tlv(0x03, &[0x00, 0x04]);
            let ext_ku = enc_tlv(
                0x30,
                &[enc_tlv(0x06, &[0x55, 0x1d, 0x0f]), enc_tlv(0x04, &ku_val)].concat(),
            );
            extensions_vec.extend_from_slice(&ext_ku);
        }

        let mut tbs_parts = Vec::new();
        tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])));
        tbs_parts.extend_from_slice(&serial);
        tbs_parts.extend_from_slice(&sig_alg);
        tbs_parts.extend_from_slice(&issuer);
        tbs_parts.extend_from_slice(&validity);
        tbs_parts.extend_from_slice(&subject);
        tbs_parts.extend_from_slice(&spki);

        if !extensions_vec.is_empty() {
            let exts_seq = enc_tlv(0x30, &extensions_vec);
            tbs_parts.extend_from_slice(&enc_tlv(0xa3, &exts_seq));
        }

        let tbs = enc_tlv(0x30, &tbs_parts);
        let signature_value = enc_tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc]);
        enc_tlv(0x30, &[tbs, sig_alg, signature_value].concat())
    }

    // RFC 5280, Section 6.1: Maximum Chain Length Constant Verification
    // "MAX_CHAIN constant must equal 16"
    #[test]
    fn rfc5280_sec6_1_max_chain_constant() {
        assert_eq!(MAX_CHAIN, 16);
    }

    // RFC 5280, Section 6.1.3: Signature Verification Helper (Positive)
    // "signed_by must return Ok(()) when verifier succeeds"
    #[test]
    fn rfc5280_sec6_1_3_signed_by_positive() {
        let verifier = DummyVerifier { valid: true };
        let child_der = make_cert_helper("Child", "Issuer", b"200101000000Z", b"300101000000Z", None, false);
        let issuer_der = make_cert_helper("Issuer", "Issuer", b"200101000000Z", b"300101000000Z", Some((true, None)), true);
        let child = Cert::parse(&child_der).unwrap();
        let issuer = Cert::parse(&issuer_der).unwrap();

        assert_eq!(signed_by(&child, &issuer, &verifier), Ok(()));
    }

    // RFC 5280, Section 6.1.3: Signature Verification Helper (Negative)
    // "signed_by must return Error::BadSignature when verifier returns false"
    #[test]
    fn rfc5280_sec6_1_3_signed_by_bad_signature_negative() {
        let verifier = DummyVerifier { valid: false };
        let child_der = make_cert_helper("Child", "Issuer", b"200101000000Z", b"300101000000Z", None, false);
        let issuer_der = make_cert_helper("Issuer", "Issuer", b"200101000000Z", b"300101000000Z", Some((true, None)), true);
        let child = Cert::parse(&child_der).unwrap();
        let issuer = Cert::parse(&issuer_der).unwrap();

        assert_eq!(signed_by(&child, &issuer, &verifier), Err(Error::BadSignature));
    }

    // RFC 5280, Section 6.1.4: CA Verification Basic Constraints Check (Negative)
    // "check_ca must return Error::NotCa if basicConstraints ca flag is false"
    #[test]
    fn rfc5280_sec6_1_4_check_ca_not_ca_basic_constraints_negative() {
        let verifier = DummyVerifier { valid: true };
        let child_der = make_cert_helper("Child", "NonCA", b"200101000000Z", b"300101000000Z", None, false);
        let non_ca_der = make_cert_helper("NonCA", "Root", b"200101000000Z", b"300101000000Z", Some((false, None)), true);
        let child = Cert::parse(&child_der).unwrap();
        let non_ca = Cert::parse(&non_ca_der).unwrap();

        assert_eq!(check_ca(&child, &non_ca, 0, 1600000000, &verifier), Err(Error::NotCa));
    }

        // RFC 5280, Section 4.2.1.3: CA Verification Key Usage Check (Negative)
        // "check_ca must return Error::NotCa if keyUsage is present but keyCertSign bit is unset"
        #[test]
        fn rfc5280_sec6_1_4_check_ca_not_ca_key_usage_negative() {
            let verifier = DummyVerifier { valid: true };
            let child_der = make_cert_helper("Child", "CA", b"200101000000Z", b"300101000000Z", None, false);

            // CA certificate with basicConstraints ca=true, but keyUsage present without keyCertSign (e.g. digitalSignature = 0x80)
            let sig_alg_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
            let sig_alg = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_oid));
            let serial = enc_tlv(0x02, &[0x01]);
            let issuer = enc_tlv(0x30, &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"Root").as_slice()].concat())));
            let subject = enc_tlv(0x30, &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"CA").as_slice()].concat())));
            let validity = enc_tlv(0x30, &[enc_tlv(0x17, b"200101000000Z"), enc_tlv(0x17, b"300101000000Z")].concat());
            let spki = enc_tlv(0x30, &[sig_alg.clone(), enc_tlv(0x03, &[0x00, 0x01])].concat());

            // BasicConstraints: ca = true
            let bc_val = enc_tlv(0x30, &enc_tlv(0x01, &[0xff]));
            let ext_bc = enc_tlv(0x30, &[enc_tlv(0x06, &[0x55, 0x1d, 0x13]), enc_tlv(0x04, &bc_val)].concat());

            // KeyUsage: present, but keyCertSign (bit 5) is unset (e.g. 0x80 = digitalSignature only)
            let ku_val = enc_tlv(0x03, &[0x00, 0x80]);
            let ext_ku = enc_tlv(0x30, &[enc_tlv(0x06, &[0x55, 0x1d, 0x0f]), enc_tlv(0x04, &ku_val)].concat());

            let exts_seq = enc_tlv(0x30, &[ext_bc, ext_ku].concat());
            let tbs = enc_tlv(0x30, &[
                enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])),
                serial, sig_alg.clone(), issuer, validity, subject, spki,
                enc_tlv(0xa3, &exts_seq),
            ].concat());
            let bad_ku_ca_der = enc_tlv(0x30, &[tbs, sig_alg, enc_tlv(0x03, &[0x00, 0x00])].concat());

            let child = Cert::parse(&child_der).unwrap();
            let ca_bad_ku = Cert::parse(&bad_ku_ca_der).unwrap();

            assert_eq!(check_ca(&child, &ca_bad_ku, 0, 1600000000, &verifier), Err(Error::NotCa));
        }

    // RFC 5280, Section 6.1.4: Path Length Constraint Verification (Negative)
    // "check_ca must return Error::PathLength if below exceeds path_len"
    #[test]
    fn rfc5280_sec6_1_4_check_ca_path_length_exceeded_negative() {
        let verifier = DummyVerifier { valid: true };
        let child_der = make_cert_helper("Child", "CA", b"200101000000Z", b"300101000000Z", None, false);
        let ca_pl0_der = make_cert_helper("CA", "Root", b"200101000000Z", b"300101000000Z", Some((true, Some(0))), true);
        let child = Cert::parse(&child_der).unwrap();
        let ca_pl0 = Cert::parse(&ca_pl0_der).unwrap();

        assert_eq!(check_ca(&child, &ca_pl0, 1, 1600000000, &verifier), Err(Error::PathLength));
    }

    // RFC 5280, Section 6.1.4: CA Verification Valid Intermediate (Positive)
    // "check_ca returns Ok(()) for valid intermediate CA within path length"
    #[test]
    fn rfc5280_sec6_1_4_check_ca_valid_intermediate_positive() {
        let verifier = DummyVerifier { valid: true };
        let child_der = make_cert_helper("Child", "CA", b"200101000000Z", b"300101000000Z", None, false);
        let ca_der = make_cert_helper("CA", "Root", b"200101000000Z", b"300101000000Z", Some((true, Some(1))), true);
        let child = Cert::parse(&child_der).unwrap();
        let ca = Cert::parse(&ca_der).unwrap();

        assert_eq!(check_ca(&child, &ca, 0, 1600000000, &verifier), Ok(()));
    }

    // RFC 5280, Section 6.1.3: Path Building Untrusted Issuer (Negative)
    // "build_path returns Error::UntrustedIssuer when no path to anchor exists"
    #[test]
    fn rfc5280_sec6_1_3_build_path_untrusted_issuer_negative() {
        let verifier = DummyVerifier { valid: true };
        let leaf_der = make_cert_helper("Server", "Unknown CA", b"200101000000Z", b"300101000000Z", None, false);
        let leaf = Cert::parse(&leaf_der).unwrap();

        assert_eq!(build_path(&leaf, &[leaf_der.as_slice()], &[], 1600000000, &verifier), Err(Error::UntrustedIssuer));
    }

    // RFC 5280, Section 6.1.3: Path Building Direct to Anchor (Positive)
    // "build_path returns Ok(()) when leaf is signed directly by trust anchor"
    #[test]
    fn rfc5280_sec6_1_3_build_path_direct_to_anchor_positive() {
        let verifier = DummyVerifier { valid: true };
        let root_der = make_cert_helper("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", Some((true, None)), true);
        let leaf_der = make_cert_helper("Server", "Root CA", b"200101000000Z", b"300101000000Z", None, false);
        let leaf = Cert::parse(&leaf_der).unwrap();

        assert_eq!(build_path(&leaf, &[leaf_der.as_slice()], &[root_der.as_slice()], 1600000000, &verifier), Ok(()));
    }

    // RFC 5280, Section 6.1.3: Path Building Via Intermediate CA (Positive)
    // "build_path returns Ok(()) when path goes through intermediate CA to trust anchor"
    #[test]
    fn rfc5280_sec6_1_3_build_path_via_intermediate_ca_positive() {
        let verifier = DummyVerifier { valid: true };
        let root_der = make_cert_helper("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", Some((true, None)), true);
        let inter_der = make_cert_helper("Inter CA", "Root CA", b"200101000000Z", b"300101000000Z", Some((true, None)), true);
        let leaf_der = make_cert_helper("Server", "Inter CA", b"200101000000Z", b"300101000000Z", None, false);
        let leaf = Cert::parse(&leaf_der).unwrap();

        let chain = [leaf_der.as_slice(), inter_der.as_slice()];
        let anchors = [root_der.as_slice()];

        assert_eq!(build_path(&leaf, &chain, &anchors, 1600000000, &verifier), Ok(()));
    }
}
