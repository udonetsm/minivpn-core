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
    pub fn parse(method: u8, data: &'a [u8]) -> Result<Self, Error> {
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


#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    // Helper to construct DER Tag-Length-Value octets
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

    // RFC 7296, Section 3.8: RSA Digital Signature Auth Method Constant
    // "Auth Method 1: RSA Digital Signature"
    #[test]
    fn rfc7296_sec3_8_rsa_signature_constant() {
        assert_eq!(RSA_SIGNATURE, 1);
    }

    // RFC 7427, Section 3: Digital Signature Auth Method Constant
    // "Auth Method 14: Digital Signature"
    #[test]
    fn rfc7427_sec3_digital_signature_constant() {
        assert_eq!(DIGITAL_SIGNATURE, 14);
    }

    // RFC 8017, Section 8.2 & RFC 5280, Section 4.1.1.2: RSA Algorithm OID Prefix Constant
    // "1.2.840.113549.1.1" DER octets
    #[test]
    fn rfc8017_sec8_2_rsa_prefix_constant() {
        assert_eq!(RSA_PREFIX, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01]);
    }

    // RFC 5758, Section 3.2 & RFC 5280, Section 4.1.1.2: ECDSA Algorithm OID Prefix Constant
    // "1.2.840.10045.4.3" DER octets
    #[test]
    fn rfc5758_sec3_2_ecdsa_prefix_constant() {
        assert_eq!(ECDSA_PREFIX, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03]);
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for RSA-SHA1 (Positive)
    // OID 1.2.840.113549.1.1.5 = sha1WithRSAEncryption
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_sha1_positive() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::RsaSha1));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for RSA-SHA256 (Positive)
    // OID 1.2.840.113549.1.1.11 = sha256WithRSAEncryption
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_sha256_positive() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::RsaSha256));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for RSA-SHA384 (Positive)
    // OID 1.2.840.113549.1.1.12 = sha384WithRSAEncryption
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_sha384_positive() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::RsaSha384));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for RSA-SHA512 (Positive)
    // OID 1.2.840.113549.1.1.13 = sha512WithRSAEncryption
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_sha512_positive() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::RsaSha512));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for Unknown RSA Tail (Negative)
    // OID 1.2.840.113549.1.1.99
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_unknown_tail_negative() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x63];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::UnsupportedAlgorithm));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for ECDSA-SHA256 (Positive)
    // OID 1.2.840.10045.4.3.2 = ecdsa-with-SHA256
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_ecdsa_sha256_positive() {
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::EcdsaSha256));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for ECDSA-SHA384 (Positive)
    // OID 1.2.840.10045.4.3.3 = ecdsa-with-SHA384
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_ecdsa_sha384_positive() {
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::EcdsaSha384));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for ECDSA-SHA512 (Positive)
    // OID 1.2.840.10045.4.3.4 = ecdsa-with-SHA512
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_ecdsa_sha512_positive() {
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::EcdsaSha512));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing for Unknown ECDSA Tail (Negative)
    // OID 1.2.840.10045.4.3.99
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_ecdsa_unknown_tail_negative() {
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x63];
        let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::UnsupportedAlgorithm));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing Non-SEQUENCE Tag (Negative)
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_non_sequence_negative() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
        let der = enc_tlv(0x04, &enc_tlv(0x06, &oid));
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::Malformed));
    }

    // RFC 5280, Section 4.1.1.2: AlgorithmIdentifier Parsing Trailing Data (Negative)
    #[test]
    fn rfc5280_sec4_1_1_2_from_algorithm_identifier_trailing_bytes_negative() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
        let mut der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        der.push(0x00);
        assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::Malformed));
    }

    // RFC 7296, Section 3.8: Signature Parsing Method 1 Positive
    #[test]
    fn rfc7296_sec3_8_signature_parse_method1_positive() {
        let data = b"rsa_sig_val";
        let sig = Signature::parse(RSA_SIGNATURE, data).unwrap();
        assert_eq!(sig.alg, SigAlg::RsaSha1);
        assert_eq!(sig.value, data);
    }

    // RFC 7296, Section 3.8: Signature Parsing Method 1 Empty Payload Negative
    #[test]
    fn rfc7296_sec3_8_signature_parse_method1_empty_negative() {
        assert_eq!(Signature::parse(RSA_SIGNATURE, &[]), Err(Error::Malformed));
    }

    // RFC 7427, Section 3: Signature Parsing Method 14 Positive
    #[test]
    fn rfc7427_sec3_signature_parse_method14_positive() {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid));
        let sig_val = b"sig_bytes";

        let mut data = Vec::new();
        data.push(alg_id.len() as u8);
        data.extend_from_slice(&alg_id);
        data.extend_from_slice(sig_val);

        let sig = Signature::parse(DIGITAL_SIGNATURE, &data).unwrap();
        assert_eq!(sig.alg, SigAlg::RsaSha256);
        assert_eq!(sig.value, sig_val);
    }

    // RFC 7427, Section 3: Signature Parsing Method 14 Truncated Payload Negative
    #[test]
    fn rfc7427_sec3_signature_parse_method14_truncated_length_negative() {
        let data = [10, 1, 2, 3];
        assert_eq!(Signature::parse(DIGITAL_SIGNATURE, &data), Err(Error::Malformed));
    }

    // RFC 7427, Section 3: Signature Parsing Method 14 Empty Payload Negative
    #[test]
    fn rfc7427_sec3_signature_parse_method14_empty_negative() {
        assert_eq!(Signature::parse(DIGITAL_SIGNATURE, &[]), Err(Error::Malformed));
    }

    // RFC 7296, Section 3.8: Signature Parsing Unsupported Method Negative
    #[test]
    fn rfc7296_sec3_8_signature_parse_unsupported_method_negative() {
        assert_eq!(Signature::parse(2, &[0x01]), Err(Error::UnsupportedMethod));
    }
}
