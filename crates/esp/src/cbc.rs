//! AES-CBC (RFC 3602) with HMAC-SHA1-96 (RFC 2404) or HMAC-SHA256-128
//! (RFC 4868) for ESP.

use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;
use cbc::cipher::{
    Block, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt,
    InnerIvInit, KeyInit,
};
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
    fn icv_len(&self) -> usize {
        match self {
            Auth::Sha1(_) => 12,
            Auth::Sha256(_) => 16,
        }
    }
}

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

pub(crate) struct Cbc {
    cipher: Cipher,
    auth: Auth,
}

impl Cbc {
    pub(crate) fn new(key_bits: u16, integ: u16, keymat: &[u8]) -> Result<Self, Error> {
        let key_len = match key_bits {
            128 => 16,
            256 => 32,
            _ => return Err(Error::Unsupported),
        };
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

        // hmac 0.13: new_from_slice живёт в KeyInit, а не в Mac.
        let auth = if integ == AUTH_SHA1_96 {
            Auth::Sha1(
                Hmac::<Sha1>::new_from_slice(auth_key).map_err(|_| Error::KeyLength)?,
            )
        } else {
            Auth::Sha256(
                Hmac::<Sha256>::new_from_slice(auth_key).map_err(|_| Error::KeyLength)?,
            )
        };

        Ok(Self { cipher, auth })
    }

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
    C: BlockCipherEncrypt + Clone,
{
    let mut mode = cbc::Encryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;

    for block in data.chunks_exact_mut(BLOCK_LEN) {
        // cipher 0.5: from_mut_slice deprecated, используем TryFrom.
        let block = <&mut Block<cbc::Encryptor<C>>>::try_from(block)
            .map_err(|_| Error::Malformed)?;
        // cipher 0.5: метод называется encrypt_block, без _mut.
        mode.encrypt_block(block);
    }
    Ok(())
}

fn decrypt<C>(cipher: &C, iv: &[u8], data: &mut [u8]) -> Result<(), Error>
where
    C: BlockCipherDecrypt + Clone,
{
    let mut mode = cbc::Decryptor::<C>::inner_iv_slice_init(cipher.clone(), iv)
        .map_err(|_| Error::Malformed)?;

    for block in data.chunks_exact_mut(BLOCK_LEN) {
        let block = <&mut Block<cbc::Decryptor<C>>>::try_from(block)
            .map_err(|_| Error::Malformed)?;
        mode.decrypt_block(block);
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

        getrandom::fill(iv).map_err(|_| Error::Random)?;

        match &self.cipher {
            Cipher::Aes128(c) => encrypt(c, iv, data)?,
            Cipher::Aes256(c) => encrypt(c, iv, data)?,
        }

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

        self.verify(header, iv, data, icv)?;

        match &self.cipher {
            Cipher::Aes128(c) => decrypt(c, iv, data),
            Cipher::Aes256(c) => decrypt(c, iv, data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 3602, section 2.4: AES has a fixed block size of 16 octets (128 bits).
    #[test]
    fn rfc3602_2_4_unit_block_len_constant() {
        assert_eq!(BLOCK_LEN, 16);
    }

    // RFC 2404: AUTH_HMAC_SHA1_96 transform identifier is 2.
    #[test]
    fn rfc2404_unit_auth_sha1_96_constant() {
        assert_eq!(AUTH_SHA1_96, 2);
    }

    // RFC 4868, section 2.6: AUTH_HMAC_SHA2_256_128 transform identifier is 12.
    #[test]
    fn rfc4868_2_6_unit_auth_sha256_128_constant() {
        assert_eq!(AUTH_SHA256_128, 12);
    }

    // RFC 3602, section 2.1: Key length MUST be 128 or 256 bits for AES-CBC.
    #[test]
    fn rfc3602_2_1_unit_cbc_new_invalid_key_bits_error() {
        assert_eq!(
            Cbc::new(192, AUTH_SHA1_96, &[0; 44]).err(),
            Some(Error::Unsupported)
        );
    }

    // RFC 7296, section 3.3.2: Integrity algorithm ID must be supported.
    #[test]
    fn rfc2404_unit_cbc_new_invalid_auth_algo_error() {
        assert_eq!(
            Cbc::new(128, 999, &[0; 36]).err(),
            Some(Error::Unsupported)
        );
    }

    // RFC 3602 / RFC 2404: Total keymat length must equal encryption key length plus authentication key length.
    #[test]
    fn rfc3602_unit_cbc_new_keymat_length_mismatch_error() {
        assert_eq!(
            Cbc::new(128, AUTH_SHA1_96, &[0; 10]).err(),
            Some(Error::KeyLength)
        );
    }

    // RFC 2404: HMAC-SHA1-96 produces a 12-octet (96-bit) ICV.
    #[test]
    fn rfc2404_unit_cbc_aes128_sha1_icv_len() {
        let cbc = Cbc::new(128, AUTH_SHA1_96, &[0; 36]).unwrap();
        assert_eq!(cbc.icv_len(), 12);
        assert_eq!(cbc.iv_len(), 16);
        assert_eq!(cbc.block_len(), 16);
    }

    // RFC 4868, section 2.6: HMAC-SHA256-128 produces a 16-octet (128-bit) ICV.
    #[test]
    fn rfc4868_2_6_unit_cbc_aes256_sha256_icv_len() {
        let cbc = Cbc::new(256, AUTH_SHA256_128, &[0; 64]).unwrap();
        assert_eq!(cbc.icv_len(), 16);
        assert_eq!(cbc.iv_len(), 16);
        assert_eq!(cbc.block_len(), 16);
    }
}
