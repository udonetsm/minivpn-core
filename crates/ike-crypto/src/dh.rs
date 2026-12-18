//! Diffie-Hellman groups 14 and 15 (RFC 3526) and 19 (RFC 5903), with the
//! recipient tests of RFC 6989.
//!
//! The private value is the caller's: fresh output of a cryptographically
//! secure RNG for every exchange, never reused (RFC 6989, section 2.2).

use crypto_bigint::modular::FixedMontyForm;
use crypto_bigint::{Odd, U256, U2048, U3072};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{ecdh, PublicKey, SecretKey};

use crate::Error;

/// MODP private exponent: 320 bits (RFC 3526, section 8).
const MODP_PRIVATE_LEN: usize = 40;
/// One P-256 field element or scalar (RFC 5903, section 7).
const ECP256_LEN: usize = 32;
/// SEC 1 tag of an uncompressed point; not sent in KE (RFC 5903, section 7).
const UNCOMPRESSED: u8 = 4;

const P256_ORDER: U256 = U256::from_be_hex(
    "\
     FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
);

/// Prime of group 14 (RFC 3526, section 3).
const P14: U2048 = U2048::from_be_hex(
    "\
     FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\
     98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
     9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
     E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
     3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

/// Prime of group 15 (RFC 3526, section 4).
const P15: U3072 = U3072::from_be_hex(
    "\
     FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\
     98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
     9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
     E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
     3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\
     A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\
     ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\
     D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\
     08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);

/// A supported Diffie-Hellman group (RFC 7296, section 3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhGroup {
    /// 2048-bit MODP, id 14 (RFC 3526, section 3).
    Modp2048,
    /// 3072-bit MODP, id 15 (RFC 3526, section 4).
    Modp3072,
    /// 256-bit random ECP, id 19 (RFC 5903).
    Ecp256,
}

/// `base^private mod p` for the MODP groups (RFC 3526). With `peer` absent the
/// base is the generator 2, otherwise the peer value, which must satisfy
/// `1 < r < p-1` (RFC 6989, section 2.1). The result has the length of the
/// modulus, zero padded (RFC 7296, sections 2.14 and 3.4).
macro_rules! modp {
    ($name:ident, $uint:ty, $prime:ident) => {
        fn $name(private: &[u8], peer: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error> {
            let mut wide = [0u8; <$uint>::BYTES];
            wide[<$uint>::BYTES - private.len()..].copy_from_slice(private);
            let exponent = <$uint>::from_be_slice(&wide);

            // 0 and 1 give a public value outside the legal range.
            if exponent <= <$uint>::ONE {
                return Err(Error::PrivateKey);
            }

            let base = match peer {
                None => <$uint>::from_u8(2),
                Some(bytes) => {
                    let r = <$uint>::from_be_slice(bytes);
                    if r <= <$uint>::ONE || r >= $prime.wrapping_sub(&<$uint>::ONE) {
                        return Err(Error::PublicValue);
                    }
                    r
                }
            };
        
            let params = crypto_bigint::modular::FixedMontyParams::new(
    	        Odd::new($prime).expect("MODP prime is odd"),
	    );

             let result = FixedMontyForm::new(&base, &params)
                .pow_bounded_exp(&exponent, (MODP_PRIVATE_LEN * 8) as u32)
                .retrieve();

            out.copy_from_slice(&result.to_be_bytes());
            Ok(())
        }
    };
}

modp!(modp2048, U2048, P14);
modp!(modp3072, U3072, P15);

/// A scalar in `[1, n-1]` (RFC 5903, section 2).
fn ecp_secret(private: &[u8]) -> Result<SecretKey, Error> {
    if private.len() != ECP256_LEN {
        return Err(Error::PrivateKey);
    }

    let scalar = U256::from_be_slice(private);
    if private.iter().all(|&byte| byte == 0) || scalar >= P256_ORDER {
    return Err(Error::PrivateKey);
}

    SecretKey::from_slice(private).map_err(|_| Error::PrivateKey)
}

/// Public value `x | y` (RFC 5903, section 7).
fn ecp256_public(private: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let point = ecp_secret(private)?.public_key().to_sec1_point(false);
    out.copy_from_slice(&point.as_bytes()[1..]);
    Ok(())
}

/// Shared secret: x of the common point (RFC 5903, section 7). The peer point
/// must satisfy the curve equation (RFC 6989, section 2.3).
fn ecp256_shared(private: &[u8], peer: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let secret = ecp_secret(private)?;
    let mut sec1 = [UNCOMPRESSED; 1 + 2 * ECP256_LEN];
    sec1[1..].copy_from_slice(peer);
    let public = PublicKey::from_sec1_bytes(&sec1).map_err(|_| Error::PublicValue)?;
    let shared = ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(())
}

impl DhGroup {
    /// Maps a Transform ID of type 4 (RFC 7296, section 3.3.2).
    pub fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            14 => Ok(DhGroup::Modp2048),
            15 => Ok(DhGroup::Modp3072),
            19 => Ok(DhGroup::Ecp256),
            _ => Err(Error::Unsupported),
        }
    }

    /// Random octets the caller supplies as the private value
    /// (RFC 7296, section 2.12).
    pub fn private_len(self) -> usize {
        match self {
            DhGroup::Modp2048 | DhGroup::Modp3072 => MODP_PRIVATE_LEN,
            DhGroup::Ecp256 => ECP256_LEN,
        }
    }

    /// Size of Key Exchange Data (RFC 7296, section 3.4; RFC 5903, section 7).
    pub fn public_len(self) -> usize {
        match self {
            DhGroup::Modp2048 => U2048::BYTES,
            DhGroup::Modp3072 => U3072::BYTES,
            DhGroup::Ecp256 => 2 * ECP256_LEN,
        }
    }

    /// Size of g^ir (RFC 7296, section 2.14; RFC 5903, section 7).
    pub fn shared_len(self) -> usize {
        match self {
            DhGroup::Modp2048 => U2048::BYTES,
            DhGroup::Modp3072 => U3072::BYTES,
            DhGroup::Ecp256 => ECP256_LEN,
        }
    }

    /// Writes the public value for KE into `out` and returns its size
    /// (RFC 7296, section 3.4). `PrivateKey` means: draw new random octets.
    pub fn public(self, private: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.check_private(private)?;
        let len = self.public_len();
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        match self {
            DhGroup::Modp2048 => modp2048(private, None, out)?,
            DhGroup::Modp3072 => modp3072(private, None, out)?,
            DhGroup::Ecp256 => ecp256_public(private, out)?,
        }
        Ok(len)
    }

    /// Checks the peer's Key Exchange Data, writes g^ir into `out` and returns
    /// its size (RFC 7296, section 2.14; RFC 6989, section 2). A message that
    /// yields `PublicValue` must not be used (RFC 6989, section 2.5).
    pub fn shared(self, private: &[u8], peer: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.check_private(private)?;
        if peer.len() != self.public_len() {
            return Err(Error::PublicValue);
        }
        let len = self.shared_len();
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        match self {
            DhGroup::Modp2048 => modp2048(private, Some(peer), out)?,
            DhGroup::Modp3072 => modp3072(private, Some(peer), out)?,
            DhGroup::Ecp256 => ecp256_shared(private, peer, out)?,
        }
        Ok(len)
    }

    /// The private value has a fixed size per group (RFC 7296, section 2.12).
    fn check_private(self, private: &[u8]) -> Result<(), Error> {
        if private.len() != self.private_len() {
            return Err(Error::KeyLength);
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3526_sec8_unit_dh_modp_private_constants() {
        // RFC 3526, Section 8: MODP private exponents use 320 bits for the estimate in this implementation.
        assert_eq!(MODP_PRIVATE_LEN, 40);
        assert_eq!(P14.to_be_bytes().len(), U2048::BYTES);
        assert_eq!(P15.to_be_bytes().len(), U3072::BYTES);
    }

    #[test]
    fn rfc5903_sec7_unit_dh_ecp256_constants() {
        // RFC 5903, Section 7: P-256 uses 32-octet coordinates and the SEC1 tag is outside KE data.
        assert_eq!(ECP256_LEN, 32);
        assert_eq!(UNCOMPRESSED, 4);
    }

    #[test]
    fn rfc5903_sec2_unit_dh_ecp_secret_rejects_invalid_scalars() {
        // RFC 5903, Section 2: P-256 scalar must be in [1, n-1].
        assert_eq!(ecp_secret(&[0u8; 32]), Err(Error::PrivateKey));
        assert_eq!(ecp_secret(&[0x01; 31]), Err(Error::PrivateKey));

        let n = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
            0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ];
        assert_eq!(ecp_secret(&n), Err(Error::PrivateKey));
        assert!(ecp_secret(&[0x01; 32]).is_ok());
    }

    #[test]
    fn rfc5903_sec8_1_unit_dh_ecp256_public_test_vector() {
        // RFC 5903, Section 8.1: The P-256 public key is the concatenation of x and y coordinates.
        let private = [
            0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f,
            0x70, 0xa2, 0x92, 0xda, 0xa2, 0x31, 0x6d, 0xe5,
            0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49,
            0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d, 0x14, 0x33,
        ];
        let expected = [
            0xda, 0xd0, 0xb6, 0x53, 0x94, 0x22, 0x1c, 0xf9,
            0xb0, 0x51, 0xe1, 0xfe, 0xca, 0x57, 0x87, 0xd0,
            0x98, 0xdf, 0xe6, 0x37, 0xfc, 0x90, 0xb9, 0xef,
            0x94, 0x5d, 0x0c, 0x37, 0x72, 0x58, 0x11, 0x80,
            0x52, 0x71, 0xa0, 0x46, 0x1c, 0xdb, 0x82, 0x52,
            0xd6, 0x1f, 0x1c, 0x45, 0x6f, 0xa3, 0xe5, 0x9a,
            0xb1, 0xf4, 0x5b, 0x33, 0xac, 0xcf, 0x5f, 0x58,
            0x38, 0x9e, 0x05, 0x77, 0xb8, 0x99, 0x0b, 0xb3,
        ];

        let mut actual = [0u8; 64];
        ecp256_public(&private, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn rfc6989_sec2_1_unit_dh_modp_peer_validation() {
        // RFC 6989, Section 2.1: MODP shared computation rejects peer values 0, 1, and p-1.
        let private = [0x05; 40];

        let mut out14 = [0u8; 256];
        assert_eq!(modp2048(&private, Some(&[0u8; 256]), &mut out14), Err(Error::PublicValue));
        assert_eq!(modp2048(&private, Some(&P14.wrapping_sub(&U2048::ONE).to_be_bytes()), &mut out14), Err(Error::PublicValue));

        let mut out15 = [0u8; 384];
        assert_eq!(modp3072(&private, Some(&[0u8; 384]), &mut out15), Err(Error::PublicValue));
        assert_eq!(modp3072(&private, Some(&P15.wrapping_sub(&U3072::ONE).to_be_bytes()), &mut out15), Err(Error::PublicValue));
    }

    #[test]
    fn rfc6989_sec2_3_unit_dh_ecp256_peer_validation() {
        // RFC 6989, Section 2.3: P-256 shared computation validates the peer point.
        let private = [0x05; 32];
        let mut out = [0u8; 32];

        assert_eq!(
            ecp256_shared(&private, &[0u8; 64], &mut out),
            Err(Error::PublicValue)
        );
        assert_eq!(
            ecp256_shared(&private, &[0xff; 64], &mut out),
            Err(Error::PublicValue)
        );
    }

    #[test]
    fn rfc5903_sec8_1_unit_dh_ecp256_shared_test_vector() {
        // RFC 5903, Section 8.1: P-256 shared secret consists of the x coordinate of the common point.
        let private = [
            0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f,
            0x70, 0xa2, 0x92, 0xda, 0xa2, 0x31, 0x6d, 0xe5,
            0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49,
            0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d, 0x14, 0x33,
        ];
        let peer = [
            0xd1, 0x2d, 0xfb, 0x52, 0x89, 0xc8, 0xd4, 0xf8,
            0x12, 0x08, 0xb7, 0x02, 0x70, 0x39, 0x8c, 0x34,
            0x22, 0x96, 0x97, 0x0a, 0x0b, 0xcc, 0xb7, 0x4c,
            0x73, 0x6f, 0xc7, 0x55, 0x44, 0x94, 0xbf, 0x63,
            0x56, 0xfb, 0xf3, 0xca, 0x36, 0x6c, 0xc2, 0x3e,
            0x81, 0x57, 0x85, 0x4c, 0x13, 0xc5, 0x8d, 0x6a,
            0xac, 0x23, 0xf0, 0x46, 0xad, 0xa3, 0x0f, 0x83,
            0x53, 0xe7, 0x4f, 0x33, 0x03, 0x98, 0x72, 0xab,
        ];
        let expected = [
            0xd6, 0x84, 0x0f, 0x6b, 0x42, 0xf6, 0xed, 0xaf,
            0xd1, 0x31, 0x16, 0xe0, 0xe1, 0x25, 0x65, 0x20,
            0x2f, 0xef, 0x8e, 0x9e, 0xce, 0x7d, 0xce, 0x03,
            0x81, 0x24, 0x64, 0xd0, 0x4b, 0x94, 0x42, 0xde,
        ];

        let mut actual = [0u8; 32];
        ecp256_shared(&private, &peer, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}




