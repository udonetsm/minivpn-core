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
    let leaf = Cert::doit(first)?;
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
            let Ok(anchor) = Cert::doit(der) else {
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
            let Ok(ca) = Cert::doit(der) else { continue };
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
