//! Diffie-Hellman groups 14 and 15 (RFC 3526) and 19 (RFC 5903), with the
//! recipient tests of RFC 6989.
//!
//! The private value is the caller's: fresh output of a cryptographically
//! secure RNG for every exchange, never reused (RFC 6989, section 2.2).

use crypto_bigint::modular::FixedMontyForm;
use crypto_bigint::{Odd, U2048, U3072};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{ecdh, PublicKey, SecretKey};

use crate::Error;

/// MODP private exponent: 320 bits (RFC 3526, section 8).
const MODP_PRIVATE_LEN: usize = 40;
/// One P-256 field element or scalar (RFC 5903, section 7).
const ECP256_LEN: usize = 32;
/// SEC 1 tag of an uncompressed point; not sent in KE (RFC 5903, section 7).
const UNCOMPRESSED: u8 = 4;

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
