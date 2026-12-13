//! AES-128/256-GCM with a 16 octet ICV for ESP (RFC 4106).

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes128Gcm, Aes256Gcm, Nonce, Tag,
};

use crate::{Error, Header, Transform};

/// Salt taken from the keying material (RFC 4106, section 4).
const SALT_LEN: usize = 4;
/// Explicit IV (RFC 4106, section 3.1).
const IV_LEN: usize = 8;
/// ICV (RFC 4106, section 6).
const ICV_LEN: usize = 16;

/// Cipher for one of the key sizes (RFC 4106, section 8.1).
enum Cipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

/// AES-GCM transform of one direction.
pub(crate) struct Gcm {
    cipher: Cipher,
    salt: [u8; SALT_LEN],
}

impl Gcm {
    /// Keying material is the key, then the salt; `key_bits` is the
    /// negotiated key size (RFC 4106, section 8.1).
    pub(crate) fn new(key_bits: u16, keymat: &[u8]) -> Result<Self, Error> {
        let key_len = match key_bits {
            128 => 16,
            256 => 32,
            _ => return Err(Error::Unsupported),
        };
        if keymat.len() != key_len + SALT_LEN {
            return Err(Error::KeyLength);
        }
        let (key, tail) = keymat.split_at(key_len);
        let cipher = if key_bits == 128 {
            Cipher::Aes128(Aes128Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        } else {
            Cipher::Aes256(Aes256Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        };
        let mut salt = [0; SALT_LEN];
        salt.copy_from_slice(tail);
        Ok(Self { cipher, salt })
    }

    /// Nonce is salt followed by the IV (RFC 4106, section 4).
    fn nonce(&self, iv: &[u8]) -> Result<[u8; SALT_LEN + IV_LEN], Error> {
        if iv.len() != IV_LEN {
            return Err(Error::Malformed);
        }
        let mut nonce = [0; SALT_LEN + IV_LEN];
        nonce[..SALT_LEN].copy_from_slice(&self.salt);
        nonce[SALT_LEN..].copy_from_slice(iv);
        Ok(nonce)
    }
}

/// Additional authenticated data: SPI and the 32 or 64 bit sequence number
/// (RFC 4106, section 5). Returns the buffer and the used length.
fn aad(header: Header) -> ([u8; 12], usize) {
    let mut aad = [0; 12];
    aad[..4].copy_from_slice(&header.spi.to_be_bytes());
    if header.esn {
        aad[4..].copy_from_slice(&header.seq.to_be_bytes());
        (aad, 12)
    } else {
        aad[4..8].copy_from_slice(&(header.seq as u32).to_be_bytes());
        (aad, 8)
    }
}

impl Transform for Gcm {
    fn iv_len(&self) -> usize {
        IV_LEN
    }

    fn icv_len(&self) -> usize {
        ICV_LEN
    }

    // GCM needs no padding of its own; ESP still aligns to 4 octets.
    fn block_len(&self) -> usize {
        1
    }

    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error> {
        if iv.len() != IV_LEN || icv.len() != ICV_LEN {
            return Err(Error::Malformed);
        }
        // The sequence number is a unique IV for one key
        // (RFC 4106, section 3.1).
        iv.copy_from_slice(&header.seq.to_be_bytes());
        let nonce = self.nonce(iv)?;
        let (aad, len) = aad(header);
        let (nonce, aad) = (&Nonce::from(nonce), &aad[..len]);
        let tag = match &self.cipher {
            Cipher::Aes128(c) => c.encrypt_inout_detached(nonce, aad, (&mut data[..]).into()),
            Cipher::Aes256(c) => c.encrypt_inout_detached(nonce, aad, (&mut data[..]).into()),
        }
        .map_err(|_| Error::Malformed)?;
        icv.copy_from_slice(&tag);
        Ok(())
    }

    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        if icv.len() != ICV_LEN {
            return Err(Error::Malformed);
        }
        let nonce = self.nonce(iv)?;
        let (aad, len) = aad(header);
        let (nonce, aad) = (&Nonce::from(nonce), &aad[..len]);
        let tag = Tag::try_from(icv).map_err(|_| Error::Malformed)?;
        match &self.cipher {
            Cipher::Aes128(c) => {
                c.decrypt_inout_detached(nonce, aad, (&mut data[..]).into(), &tag)
            }
            Cipher::Aes256(c) => {
                c.decrypt_inout_detached(nonce, aad, (&mut data[..]).into(), &tag)
            }
        }
        .map_err(|_| Error::Integrity)
    }
}
