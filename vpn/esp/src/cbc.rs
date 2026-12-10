//! AES-CBC (RFC 3602) with HMAC-SHA1-96 (RFC 2404) or HMAC-SHA256-128
//! (RFC 4868) for ESP.

use aes::{Aes128, Aes256};
use cbc::cipher::{Block, BlockDecryptMut, BlockEncryptMut, InnerIvInit, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

use crate::{Error, Header, Transform};

/// AES block and IV length (RFC 3602, sections 2.4 and 3).
const BLOCK_LEN: usize = 16;
/// AUTH_HMAC_SHA1_96 (RFC 2404).
const AUTH_SHA1_96: u16 = 2;
/// AUTH_HMAC_SHA2_256_128 (RFC 4868, section 2.6).
const AUTH_SHA256_128: u16 = 12;

enum Cipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

#[derive(Clone)]
enum Auth {
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
}

impl Auth {
    /// Truncated ICV length (RFC 2404, section 2; RFC 4868, section 2.3).
    fn icv_len(&self) -> usize {
        match self {
            Auth::Sha1(_) => 12,
            Auth::Sha256(_) => 16,
        }
    }
}

/// Feeds SPI, Sequence Number, IV and ciphertext; with ESN the high-order
/// half is appended (RFC 4303, sections 2.2.1 and 3.3.2.1).
fn feed<M: Mac>(mut mac: M, header: Header, iv: &[u8], data: &[u8]) -> M {
    mac.update(&header.spi.to_be_bytes());
    mac.update(&(header.seq as u32).to_be_bytes());
    mac.update(iv);
    mac.update(data);
    if header.esn {
        mac.update(&((header.seq >> 32) as u32).to_be_bytes());
    }
    mac
}

/// AES-CBC and HMAC transform of one direction.
pub(crate) struct Cbc {
    cipher: Cipher,
    auth: Auth,
}

impl Cbc {
    /// Keying material is the encryption key, then the integrity key
    /// (RFC 7296, section 2.17).
    pub(crate) fn new(key_bits: u16, integ: u16, keymat: &[u8]) -> Result<Self, Error> {
        let key_len = match key_bits {
            128 => 16,
            256 => 32,
            _ => return Err(Error::Unsupported),
        };
        // Integrity key length (RFC 2404, section 3; RFC 4868, section 2.1.1).
        let auth_len = match integ {
            AUTH_SHA1_96 => 20,
            AUTH_SHA256_128 => 32,
            _ => return Err(Error::Unsupported),
        };
        if keymat.len() != key_len + auth_len {
            return Err(Error::KeyLength);
        }
        let (key, auth_key) = keymat.split_at(key_len);
        let cipher = if key_bits == 128 {
            Cipher::Aes128(Aes128::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        } else {
            Cipher::Aes256(Aes256::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        };
        let auth = if integ == AUTH_SHA1_96 {
            Auth::Sha1(Mac::new_from_slice(auth_key).map_err(|_| Error::KeyLength)?)
        } else {
            Auth::Sha256(Mac::new_from_slice(auth_key).map_err(|_| Error::KeyLength)?)
        };
        Ok(Self { cipher, auth })
    }

    /// Writes the truncated HMAC (RFC 4303, section 3.3.2.1).
    fn sign(&self, header: Header, iv: &[u8], data: &[u8], icv: &mut [u8]) {
        let len = icv.len();
        match self.auth.clone() {
            Auth::Sha1(m) => {
                icv.copy_from_slice(&feed(m, header, iv, data).finalize().into_bytes()[..len])
            }
            Auth::Sha256(m) => {
                icv.copy_from_slice(&feed(m, header, iv, data).finalize().into_bytes()[..len])
            }
        }
    }

    /// Compares the ICV in constant time (RFC 4303, section 3.4.4.1).
    fn verify(&self, header: Header, iv: &[u8], data: &[u8], icv: &[u8]) -> Result<(), Error> {
        match self.auth.clone() {
            Auth::Sha1(m) => feed(m, header, iv, data).verify_truncated_left(icv),
            Auth::Sha256(m) => feed(m, header, iv, data).verify_truncated_left(icv),
        }
        .map_err(|_| Error::Integrity)
    }
}

/// CBC over whole blocks in place (RFC 3602, section 2).
fn encrypt<C>(cipher: &C, iv: &[u8], data: &mut [u8]) -> Result<(), Error>
where
    C: BlockEncryptMut + cbc::cipher::BlockCipher + Clone,
{
    let mut mode = cbc::Encryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        mode.encrypt_block_mut(Block::<cbc::Encryptor<C>>::from_mut_slice(block));
    }
    Ok(())
}

fn decrypt<C>(cipher: &C, iv: &[u8], data: &mut [u8]) -> Result<(), Error>
where
    C: BlockDecryptMut + cbc::cipher::BlockCipher + Clone,
{
    let mut mode = cbc::Decryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        mode.decrypt_block_mut(Block::<cbc::Decryptor<C>>::from_mut_slice(block));
    }
    Ok(())
}

impl Transform for Cbc {
    fn iv_len(&self) -> usize {
        BLOCK_LEN
    }

    fn icv_len(&self) -> usize {
        self.auth.icv_len()
    }

    fn block_len(&self) -> usize {
        BLOCK_LEN
    }

    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error> {
        if iv.len() != BLOCK_LEN || data.len() % BLOCK_LEN != 0 || icv.len() != self.icv_len() {
            return Err(Error::Malformed);
        }
        // The IV must be unpredictable (RFC 3602, section 3).
        getrandom::getrandom(iv).map_err(|_| Error::Random)?;
        match &self.cipher {
            Cipher::Aes128(c) => encrypt(c, iv, data)?,
            Cipher::Aes256(c) => encrypt(c, iv, data)?,
        }
        // Encrypt, then authenticate (RFC 4303, section 3.3.2.1).
        self.sign(header, iv, data, icv);
        Ok(())
    }

    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        if iv.len() != BLOCK_LEN || data.len() % BLOCK_LEN != 0 || icv.len() != self.icv_len() {
            return Err(Error::Malformed);
        }
        // Verify before decryption (RFC 4303, section 3.4.4.1).
        self.verify(header, iv, data, icv)?;
        match &self.cipher {
            Cipher::Aes128(c) => decrypt(c, iv, data),
            Cipher::Aes256(c) => decrypt(c, iv, data),
        }
    }
}
