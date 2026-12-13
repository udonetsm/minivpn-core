//! Built-in transforms selected by IANA numbers (RFC 7296, section 3.3.2).

#[cfg(feature = "aes-cbc")]
use crate::cbc::Cbc;
use crate::{gcm::Gcm, Error, Header, Inbound, Outbound, Transform};

/// ENCR_AES_GCM with a 16 octet ICV (RFC 4106, section 8.3).
const ENCR_AES_GCM_16: u16 = 20;
/// ENCR_AES_CBC (RFC 3602, section 5.3).
#[cfg(feature = "aes-cbc")]
const ENCR_AES_CBC: u16 = 12;
/// No separate integrity algorithm (RFC 7296, section 3.3).
const AUTH_NONE: u16 = 0;

/// Keying material of one AES-128-GCM direction (RFC 4106, section 8.1).
pub const KEYMAT_LEN: usize = 20;

/// A built-in transform of one direction.
pub struct Builtin(Kind);

enum Kind {
    Gcm(Gcm),
    #[cfg(feature = "aes-cbc")]
    Cbc(Cbc),
}

impl Builtin {
    /// `encr` and `integ` are IANA transform IDs, `key_bits` is the Key
    /// Length attribute (RFC 7296, section 3.3.5).
    pub fn new(encr: u16, key_bits: u16, integ: u16, keymat: &[u8]) -> Result<Self, Error> {
        match (encr, integ) {
            (ENCR_AES_GCM_16, AUTH_NONE) => Ok(Self(Kind::Gcm(Gcm::new(key_bits, keymat)?))),
            #[cfg(feature = "aes-cbc")]
            (ENCR_AES_CBC, _) => Ok(Self(Kind::Cbc(Cbc::new(key_bits, integ, keymat)?))),
            _ => Err(Error::Unsupported),
        }
    }
}

impl Transform for Builtin {
    fn iv_len(&self) -> usize {
        match &self.0 {
            Kind::Gcm(t) => t.iv_len(),
            #[cfg(feature = "aes-cbc")]
            Kind::Cbc(t) => t.iv_len(),
        }
    }

    fn icv_len(&self) -> usize {
        match &self.0 {
            Kind::Gcm(t) => t.icv_len(),
            #[cfg(feature = "aes-cbc")]
            Kind::Cbc(t) => t.icv_len(),
        }
    }

    fn block_len(&self) -> usize {
        match &self.0 {
            Kind::Gcm(t) => t.block_len(),
            #[cfg(feature = "aes-cbc")]
            Kind::Cbc(t) => t.block_len(),
        }
    }

    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error> {
        match &mut self.0 {
            Kind::Gcm(t) => t.seal(header, iv, data, icv),
            #[cfg(feature = "aes-cbc")]
            Kind::Cbc(t) => t.seal(header, iv, data, icv),
        }
    }

    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        match &mut self.0 {
            Kind::Gcm(t) => t.open(header, iv, data, icv),
            #[cfg(feature = "aes-cbc")]
            Kind::Cbc(t) => t.open(header, iv, data, icv),
        }
    }
}

impl Outbound<Builtin> {
    /// Sending SA without ESN. A key must never be reused by a new instance,
    /// because the IV restarts (RFC 4106, section 3.1).
    pub fn aes128gcm(spi: u32, keymat: &[u8; KEYMAT_LEN]) -> Result<Self, Error> {
        let transform = Builtin::new(ENCR_AES_GCM_16, 128, AUTH_NONE, keymat)?;
        Self::new(spi, false, transform)
    }
}

impl Inbound<Builtin> {
    /// Receiving SA without ESN (RFC 4106, section 8.1).
    pub fn aes128gcm(spi: u32, keymat: &[u8; KEYMAT_LEN]) -> Result<Self, Error> {
        let transform = Builtin::new(ENCR_AES_GCM_16, 128, AUTH_NONE, keymat)?;
        Self::new(spi, false, transform)
    }
}
