//! Encrypted payload protection, RFC 7296, section 3.14, and RFC 5282.
//!
//! AES-CBC (RFC 3602) with HMAC-SHA1-96 (RFC 2404) or HMAC-SHA256-128
//! (RFC 4868), and AES-GCM with a 16 octet ICV (RFC 5282). Keys are 128 or
//! 256 bits. The message is `head | IV | data | ICV` and is processed in
//! place; `head` ends with the generic header of `SK`.
//!
//! `SkAlg::from_ids(encr, key_bits, integ)`
//! - takes: negotiated transform IDs and key size.
//! - gives: the algorithm, its key sizes and field sizes.
//! - errors: `Unsupported`.
//!
//! `SkKey::new(alg, sk_e, sk_a)`
//! - takes: keys of one direction.
//! - errors: `KeyLength`.
//!
//! `SkKey::seal(msg, head_len, inner_len)`
//! - takes: the whole message with final lengths, the IV and the inner
//!   payloads already in place.
//! - gives: padding, Pad Length, ciphertext and ICV written into `msg`.
//! - errors: `Malformed`.
//!
//! `SkKey::open(msg, head_len)`
//! - takes: the whole received message.
//! - gives: the range of the decrypted inner payloads within `msg`.
//! - errors: `Integrity`, `Malformed`.

use core::ops::Range;

use aes::{Aes128, Aes256};
use aes_gcm::{
    aead::{consts::U12, AeadInOut, Nonce, Tag},
    Aes128Gcm, Aes256Gcm,
};
use cbc::cipher::{Block, BlockCipherDecrypt, BlockModeDecrypt, BlockModeEncrypt, BlockCipherEncrypt, InnerIvInit, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

use crate::{Error, KeyLens};

/// ENCR_AES_CBC (RFC 7296, section 3.3.2).
const ENCR_AES_CBC: u16 = 12;
/// AES-GCM with a 16 octet ICV (RFC 5282, section 7.2).
const ENCR_AES_GCM_16: u16 = 20;
/// AUTH_HMAC_SHA1_96 (RFC 7296, section 3.3.2).
const AUTH_SHA1_96: u16 = 2;
/// AUTH_HMAC_SHA2_256_128 (RFC 4868, section 2.6).
const AUTH_SHA256_128: u16 = 12;
/// AES block and CBC IV (RFC 3602, sections 2.4 and 3).
const BLOCK_LEN: usize = 16;
/// GCM salt, part of SK_e (RFC 5282, section 7.1).
const SALT_LEN: usize = 4;
/// GCM explicit IV (RFC 5282, section 3.1).
const GCM_IV_LEN: usize = 8;
/// GCM ICV (RFC 5282, section 3.2).
const GCM_ICV_LEN: usize = 16;

/// Integrity algorithm of a CBC suite (RFC 7296, section 3.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Integ {
    Sha1,
    Sha256,
}

/// Negotiated protection of `SK` (RFC 7296, section 3.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkAlg {
    /// AES key size in octets.
    key_len: usize,
    /// `None` is AES-GCM (RFC 5282, section 7.1).
    integ: Option<Integ>,
}

impl SkAlg {
    /// Maps transform IDs and the Key Length attribute; `integ` is zero with
    /// GCM (RFC 7296, sections 3.3.2, 3.3.3 and 3.3.5).
    pub fn from_ids(encr: u16, key_bits: u16, integ: u16) -> Result<Self, Error> {
        let key_len = match key_bits {
            128 => 16,
            256 => 32,
            _ => return Err(Error::Unsupported),
        };
        let integ = match (encr, integ) {
            (ENCR_AES_CBC, AUTH_SHA1_96) => Some(Integ::Sha1),
            (ENCR_AES_CBC, AUTH_SHA256_128) => Some(Integ::Sha256),
            (ENCR_AES_GCM_16, 0) => None,
            _ => return Err(Error::Unsupported),
        };
        Ok(SkAlg { key_len, integ })
    }

    /// Sizes of SK_e and SK_a (RFC 7296, section 2.14; RFC 5282,
    /// section 7.1; RFC 2404, section 3; RFC 4868, section 2.1.1).
    pub fn key_lens(&self) -> KeyLens {
        let (salt, integ) = match self.integ {
            None => (SALT_LEN, 0),
            Some(Integ::Sha1) => (0, 20),
            Some(Integ::Sha256) => (0, 32),
        };
        KeyLens {
            encr: self.key_len + salt,
            integ,
        }
    }

    /// IV size (RFC 3602, section 3; RFC 5282, section 3.1).
    pub fn iv_len(&self) -> usize {
        match self.integ {
            None => GCM_IV_LEN,
            Some(_) => BLOCK_LEN,
        }
    }

    /// ICV size (RFC 2404, section 2; RFC 4868, section 2.3; RFC 5282,
    /// section 3.2).
    pub fn icv_len(&self) -> usize {
        match self.integ {
            None => GCM_ICV_LEN,
            Some(Integ::Sha1) => 12,
            Some(Integ::Sha256) => 16,
        }
    }

    /// Size of inner payloads, minimal Padding and Pad Length
    /// (RFC 7296, section 3.14; RFC 5282, section 3).
    pub fn data_len(&self, inner_len: usize) -> usize {
        let block = self.block_len();
        (inner_len / block).saturating_add(1).saturating_mul(block)
    }

    /// GCM has no alignment requirement (RFC 5282, section 3).
    fn block_len(&self) -> usize {
        match self.integ {
            None => 1,
            Some(_) => BLOCK_LEN,
        }
    }

    /// Ranges of data and ICV in a message of `len` octets
    /// (RFC 7296, section 3.14).
    fn layout(&self, len: usize, head_len: usize) -> Result<(usize, usize), Error> {
        let data = head_len
            .checked_add(self.iv_len())
            .ok_or(Error::Malformed)?;
        let icv = len.checked_sub(self.icv_len()).ok_or(Error::Malformed)?;
        // Pad Length takes at least one octet; CBC needs whole blocks.
        if icv <= data || (icv - data) % self.block_len() != 0 {
            return Err(Error::Malformed);
        }
        Ok((data, icv))
    }
}

/// Expanded cipher keys of one direction.
#[allow(clippy::large_enum_variant)] // no allocator to box with
enum Keys {
    Cbc128(Aes128, Auth),
    Cbc256(Aes256, Auth),
    Gcm128(Aes128Gcm, [u8; SALT_LEN]),
    Gcm256(Aes256Gcm, [u8; SALT_LEN]),
}

/// Keyed HMAC of a CBC suite (RFC 7296, section 3.14).
#[derive(Clone)]
enum Auth {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
}

impl Auth {
    /// Writes the truncated checksum (RFC 2404, section 2; RFC 4868,
    /// section 2.3). `icv` has the size of the algorithm.
    fn sign(&self, data: &[u8], icv: &mut [u8]) {
        let len = icv.len();
        match self.clone() {
            Auth::Sha1(mut m) => {
                m.update(data);
                icv.copy_from_slice(&m.finalize().into_bytes()[..len]);
            }
            Auth::Sha256(mut m) => {
                m.update(data);
                icv.copy_from_slice(&m.finalize().into_bytes()[..len]);
            }
        }
    }

    /// Constant time comparison (RFC 7296, section 3.14).
    fn verify(&self, data: &[u8], icv: &[u8]) -> Result<(), Error> {
        match self.clone() {
            Auth::Sha1(mut m) => {
                m.update(data);
                m.verify_truncated_left(icv)
            }
            Auth::Sha256(mut m) => {
                m.update(data);
                m.verify_truncated_left(icv)
            }
        }
        .map_err(|_| Error::Integrity)
    }
}

/// Protection of one direction (SK_e and SK_a of the sender, RFC 7296,
/// section 2.14). Immutable: the caller owns the IV sequence.
pub struct SkKey {
    alg: SkAlg,
    keys: Keys,
}

impl SkKey {
    /// `sk_e` includes the GCM salt; `sk_a` is empty with GCM
    /// (RFC 5282, section 7.1).
    pub fn new(alg: SkAlg, sk_e: &[u8], sk_a: &[u8]) -> Result<Self, Error> {
        let lens = alg.key_lens();
        if sk_e.len() != lens.encr || sk_a.len() != lens.integ {
            return Err(Error::KeyLength);
        }
        let (key, tail) = sk_e.split_at(alg.key_len);
        let keys = match alg.integ {
            None => {
                let mut salt = [0; SALT_LEN];
                salt.copy_from_slice(tail);
                if alg.key_len == 16 {
                    Keys::Gcm128(
                        Aes128Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?,
                        salt,
                    )
                } else {
                    Keys::Gcm256(
                        Aes256Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?,
                        salt,
                    )
                }
            }
            Some(integ) => {
                let auth = match integ {
                    Integ::Sha1 => {
                        Auth::Sha1(Hmac::<Sha1>::new_from_slice(sk_a).map_err(|_| Error::KeyLength)?)
                    }
                    Integ::Sha256 => {
                        Auth::Sha256(Hmac::<Sha256>::new_from_slice(sk_a).map_err(|_| Error::KeyLength)?)
                    }
                };
                if alg.key_len == 16 {
                    Keys::Cbc128(
                        Aes128::new_from_slice(key).map_err(|_| Error::KeyLength)?,
                        auth,
                    )
                } else {
                    Keys::Cbc256(
                        Aes256::new_from_slice(key).map_err(|_| Error::KeyLength)?,
                        auth,
                    )
                }
            }
        };
        Ok(SkKey { alg, keys })
    }

    /// Pads, encrypts and authenticates (RFC 7296, section 3.14; RFC 5282,
    /// sections 3 and 5.1). `head_len` is the offset of the IV.
    ///
    /// The IV must be unpredictable for CBC (RFC 3602, section 3) and never
    /// repeat under one key for GCM (RFC 5282, section 3.1).
    pub fn seal(&self, msg: &mut [u8], head_len: usize, inner_len: usize) -> Result<(), Error> {
        let (data_at, icv_at) = self.alg.layout(msg.len(), head_len)?;
        // Octets left for Padding once Pad Length is counted.
        let pad = (icv_at - data_at)
            .checked_sub(1)
            .and_then(|n| n.checked_sub(inner_len))
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Error::Malformed)?;
        msg[data_at + inner_len..icv_at - 1].fill(0);
        msg[icv_at - 1] = pad;
        match &self.keys {
            Keys::Cbc128(c, auth) => {
                encrypt(c, &mut msg[head_len..icv_at])?;
                sign(auth, msg, icv_at);
            }
            Keys::Cbc256(c, auth) => {
                encrypt(c, &mut msg[head_len..icv_at])?;
                sign(auth, msg, icv_at);
            }
            Keys::Gcm128(c, salt) => gcm_seal(c, salt, msg, head_len, icv_at)?,
            Keys::Gcm256(c, salt) => gcm_seal(c, salt, msg, head_len, icv_at)?,
        }
        Ok(())
    }

    /// Verifies, decrypts and strips Padding (RFC 7296, section 3.14;
    /// RFC 5282, sections 3 and 5.1). Any Padding up to 255 octets is
    /// accepted.
    pub fn open(&self, msg: &mut [u8], head_len: usize) -> Result<Range<usize>, Error> {
        let (data_at, icv_at) = self.alg.layout(msg.len(), head_len)?;
        match &self.keys {
            Keys::Cbc128(c, auth) => {
                // The checksum is checked before decryption.
                auth.verify(&msg[..icv_at], &msg[icv_at..])?;
                decrypt(c, &mut msg[head_len..icv_at])?;
            }
            Keys::Cbc256(c, auth) => {
                auth.verify(&msg[..icv_at], &msg[icv_at..])?;
                decrypt(c, &mut msg[head_len..icv_at])?;
            }
            Keys::Gcm128(c, salt) => gcm_open(c, salt, msg, head_len, icv_at)?,
            Keys::Gcm256(c, salt) => gcm_open(c, salt, msg, head_len, icv_at)?,
        }
        let end = (icv_at - 1)
            .checked_sub(usize::from(msg[icv_at - 1]))
            .filter(|&end| end >= data_at)
            .ok_or(Error::Malformed)?;
        Ok(data_at..end)
    }
}

/// The checksum covers everything before it (RFC 7296, section 3.14).
fn sign(auth: &Auth, msg: &mut [u8], icv_at: usize) {
    let (covered, icv) = msg.split_at_mut(icv_at);
    auth.sign(covered, icv);
}

/// CBC in place over `IV | data` (RFC 3602, section 2.1).
fn encrypt<C>(cipher: &C, body: &mut [u8]) -> Result<(), Error>
where
    C: BlockCipherEncrypt + Clone,
{
    let (iv, data) = body.split_at_mut(BLOCK_LEN);
    let mut mode = cbc::Encryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        let block = <&mut Block<cbc::Encryptor<C>>>::try_from(block)
    	    .map_err(|_| Error::Malformed)?;
    mode.encrypt_block(block);
    }
    Ok(())
}

/// Inverse of `encrypt` (RFC 3602, section 2.1).
fn decrypt<C>(cipher: &C, body: &mut [u8]) -> Result<(), Error>
where
    C: BlockCipherDecrypt + Clone,
{
    let (iv, data) = body.split_at_mut(BLOCK_LEN);
    let mut mode = cbc::Decryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        let block = <&mut Block<cbc::Decryptor<C>>>::try_from(block)
    	    .map_err(|_| Error::Malformed)?;
	mode.decrypt_block(block);
    }
    Ok(())
}

/// Salt followed by the IV (RFC 5282, section 4).
fn nonce(salt: &[u8; SALT_LEN], iv: &[u8]) -> [u8; SALT_LEN + GCM_IV_LEN] {
    let mut nonce = [0; SALT_LEN + GCM_IV_LEN];
    nonce[..SALT_LEN].copy_from_slice(salt);
    nonce[SALT_LEN..].copy_from_slice(iv);
    nonce
}

/// AAD is the message up to the IV (RFC 5282, section 5.1).
fn gcm_seal<C: AeadInOut<NonceSize = U12>>(
    cipher: &C,
    salt: &[u8; SALT_LEN],
    msg: &mut [u8],
    head_len: usize,
    icv_at: usize,
) -> Result<(), Error> {
    let (head, rest) = msg.split_at_mut(head_len);
    let (iv, rest) = rest.split_at_mut(GCM_IV_LEN);
    let (data, icv) = rest.split_at_mut(icv_at - head_len - GCM_IV_LEN);
    let nonce = nonce(salt, iv);
    let tag = cipher
        .encrypt_inout_detached(&Nonce::<C>::from(nonce), head, (&mut data[..]).into())
        .map_err(|_| Error::Malformed)?;
    icv.copy_from_slice(&tag);
    Ok(())
}

/// Inverse of `gcm_seal` (RFC 5282, section 5.1).
fn gcm_open<C: AeadInOut<NonceSize = U12>>(
    cipher: &C,
    salt: &[u8; SALT_LEN],
    msg: &mut [u8],
    head_len: usize,
    icv_at: usize,
) -> Result<(), Error> {
    let (head, rest) = msg.split_at_mut(head_len);
    let (iv, rest) = rest.split_at_mut(GCM_IV_LEN);
    let (data, icv) = rest.split_at_mut(icv_at - head_len - GCM_IV_LEN);
    let nonce = nonce(salt, iv);
    cipher
        .decrypt_inout_detached(
            &Nonce::<C>::from(nonce),
            head,
            (&mut data[..]).into(),
            &Tag::<C>::try_from(&*icv).map_err(|_| Error::Integrity)?,
        )
        .map_err(|_| Error::Integrity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_14_unit_sk_alg_constants() {
        // RFC 7296, Section 3.14 & RFC 5282: Verify internal constants
        assert_eq!(ENCR_AES_CBC, 12);
        assert_eq!(ENCR_AES_GCM_16, 20);
        assert_eq!(AUTH_SHA1_96, 2);
        assert_eq!(AUTH_SHA256_128, 12);
        assert_eq!(BLOCK_LEN, 16);
        assert_eq!(SALT_LEN, 4);
        assert_eq!(GCM_IV_LEN, 8);
        assert_eq!(GCM_ICV_LEN, 16);
    }

    #[test]
    fn rfc7296_sec3_14_unit_sk_alg_layout() {
        // RFC 7296, Section 3.14: SkAlg layout validation and error paths
        let alg = SkAlg::from_ids(12, 128, 12).unwrap();
        // Valid layout
        let len = 4 + 16 + 32 + 16; // head + iv + data(32) + icv(16)
        let layout = alg.layout(len, 4);
        assert!(layout.is_ok());

        // Invalid layout: message too short
        assert_eq!(alg.layout(10, 4), Err(Error::Malformed));
    }

    #[test]
    fn rfc5282_sec4_unit_nonce_generation() {
        // RFC 5282, Section 4: Nonce concatenation from salt and IV
        let salt = [0x01, 0x02, 0x03, 0x04];
        let iv = [0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let combined = nonce(&salt, &iv);
        assert_eq!(combined, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c]);
    }
}
