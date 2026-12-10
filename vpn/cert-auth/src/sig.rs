//! The AUTH payload of a certificate login: RFC 7427, section 3 (method 14)
//! and RFC 7296, sections 2.15 and 3.8 (method 1), the signature algorithm
//! identifiers and the interface to the caller's public-key code.

use crate::der::{self, Reader};
use crate::Error;

/// Auth Method 1, RSA Digital Signature (RFC 7296, section 3.8): PKCS#1 v1.5
/// with SHA-1.
const RSA_SIGNATURE: u8 = 1;
/// Auth Method 14, Digital Signature (RFC 7427, section 3).
const DIGITAL_SIGNATURE: u8 = 14;

/// Value of the SIGNATURE_HASH_ALGORITHMS notification offering SHA-2 256,
/// 384 and 512 (RFC 7427, section 4; Hash Algorithm Identifiers 2, 3, 4).
pub const HASH_ALGORITHMS: [u8; 6] = [0, 2, 0, 3, 0, 4];

/// Hash of a signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// Signature algorithms of RFC 7427, section 3 and RFC 5280, section 4.1.1.2
/// that the server may use: PKCS#1 v1.5 (RFC 8017, section 8.2) and ECDSA
/// (RFC 5758, section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    RsaSha1,
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
}

// Algorithm OIDs, DER content octets: 1.2.840.113549.1.1.x and
// 1.2.840.10045.4.3.x.
const RSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
const ECDSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];

impl SigAlg {
    /// Hash of the algorithm.
    pub fn hash(self) -> Hash {
        match self {
            SigAlg::RsaSha1 => Hash::Sha1,
            SigAlg::RsaSha256 | SigAlg::EcdsaSha256 => Hash::Sha256,
            SigAlg::RsaSha384 | SigAlg::EcdsaSha384 => Hash::Sha384,
            SigAlg::RsaSha512 | SigAlg::EcdsaSha512 => Hash::Sha512,
        }
    }

    /// True for ECDSA, false for RSA PKCS#1 v1.5.
    pub fn is_ecdsa(self) -> bool {
        matches!(
            self,
            SigAlg::EcdsaSha256 | SigAlg::EcdsaSha384 | SigAlg::EcdsaSha512
        )
    }

    /// Reads an AlgorithmIdentifier with its header (RFC 5280,
    /// section 4.1.1.2). Parameters are not interpreted.
    pub fn from_algorithm_identifier(der: &[u8]) -> Result<Self, Error> {
        let (seq, rest) = der::take(der)?;
        if seq.tag != der::SEQUENCE || !rest.is_empty() {
            return Err(Error::Malformed);
        }
        let oid = Reader::new(seq.value).expect(der::OID)?.value;
        if let Some(&[tail]) = oid.strip_prefix(RSA_PREFIX) {
            return match tail {
                5 => Ok(SigAlg::RsaSha1),
                11 => Ok(SigAlg::RsaSha256),
                12 => Ok(SigAlg::RsaSha384),
                13 => Ok(SigAlg::RsaSha512),
                _ => Err(Error::UnsupportedAlgorithm),
            };
        }
        match oid.strip_prefix(ECDSA_PREFIX) {
            Some(&[2]) => Ok(SigAlg::EcdsaSha256),
            Some(&[3]) => Ok(SigAlg::EcdsaSha384),
            Some(&[4]) => Ok(SigAlg::EcdsaSha512),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

/// Signature check supplied by the caller, with the platform's own
/// public-key code behind it.
pub trait Verifier {
    /// True if `signature` is a valid signature of the concatenation of
    /// `message` made with the private key of `spki`.
    ///
    /// `spki` is a DER SubjectPublicKeyInfo with its header (RFC 5280,
    /// section 4.1.2.7). For ECDSA `signature` is a DER Ecdsa-Sig-Value
    /// (RFC 5480, section 2.2.3); for RSA it is the raw signature value.
    fn verify(&self, alg: SigAlg, spki: &[u8], message: &[&[u8]], signature: &[u8]) -> bool;
}

/// Authentication Data of a signature method (RFC 7427, section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    pub alg: SigAlg,
    pub value: &'a [u8],
}

impl<'a> Signature<'a> {
    /// Reads the Authentication Data of an AUTH payload with Auth Method
    /// `method` (RFC 7296, section 3.8).
    ///
    /// Method 14 is `ASN.1 Length (1 octet) | AlgorithmIdentifier |
    /// Signature Value` (RFC 7427, section 3). Other methods are
    /// `UnsupportedMethod`.
    pub fn doit(method: u8, data: &'a [u8]) -> Result<Self, Error> {
        match method {
            RSA_SIGNATURE if !data.is_empty() => Ok(Signature {
                alg: SigAlg::RsaSha1,
                value: data,
            }),
            DIGITAL_SIGNATURE => {
                let (&len, rest) = data.split_first().ok_or(Error::Malformed)?;
                if rest.len() <= usize::from(len) {
                    return Err(Error::Malformed);
                }
                let (alg, value) = rest.split_at(usize::from(len));
                Ok(Signature {
                    alg: SigAlg::from_algorithm_identifier(alg)?,
                    value,
                })
            }
            RSA_SIGNATURE => Err(Error::Malformed),
            _ => Err(Error::UnsupportedMethod),
        }
    }
}

/// The octets a peer signs in AUTH (RFC 7296, section 2.15).
///
/// For the responder these are RealMessage2, Ni and prf(SK_pr, IDr'); for the
/// initiator RealMessage1, Nr and prf(SK_pi, IDi').
#[derive(Debug, Clone, Copy)]
pub struct SignedOctets<'a> {
    /// The peer's first message, as sent (the IKE_SA_INIT message of that
    /// peer, with its header).
    pub message: &'a [u8],
    /// The other side's nonce, without the payload header.
    pub nonce: &'a [u8],
    /// prf(SK_p, ID body): the body of the ID payload without the generic
    /// header, RESERVED included.
    pub maced_id: &'a [u8],
}

impl<'a> SignedOctets<'a> {
    /// The three parts in signing order.
    pub fn parts(&self) -> [&'a [u8]; 3] {
        [self.message, self.nonce, self.maced_id]
    }
}

/// Checks the AUTH signature of the responder with the key of its
/// certificate (RFC 7296, section 2.15).
pub fn verify_auth(
    verifier: &dyn Verifier,
    spki: &[u8],
    signature: &Signature,
    octets: &SignedOctets,
) -> Result<(), Error> {
    if verifier.verify(signature.alg, spki, &octets.parts(), signature.value) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}
