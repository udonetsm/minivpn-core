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

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4106, section 8.3: IANA Transform ID 20 corresponds to ENCR_AES_GCM with 16 octet ICV.
    #[test]
    fn rfc4106_8_3_unit_encr_aes_gcm_16_constant() {
        assert_eq!(ENCR_AES_GCM_16, 20);
    }

    // RFC 7296, section 3.3: IANA Transform ID 0 corresponds to AUTH_NONE.
    #[test]
    fn rfc7296_3_3_unit_auth_none_constant() {
        assert_eq!(AUTH_NONE, 0);
    }

    // RFC 3602, section 5.3: IANA Transform ID 12 corresponds to ENCR_AES_CBC.
    #[test]
    #[cfg(feature = "aes-cbc")]
    fn rfc3602_5_3_unit_encr_aes_cbc_constant() {
        assert_eq!(ENCR_AES_CBC, 12);
    }

    // RFC 4106, section 8.1: Keying material length for AES-128-GCM is 20 octets (16 key + 4 salt).
    #[test]
    fn rfc4106_8_1_unit_keymat_len_constant() {
        assert_eq!(KEYMAT_LEN, 20);
    }

    // RFC 7296, section 3.3.2: Unsupported transform IDs return Error::Unsupported.
    #[test]
    fn rfc7296_3_3_2_unit_builtin_new_unsupported_encr_error() {
        assert_eq!(
            Builtin::new(999, 128, AUTH_NONE, &[0; 20]).err(),
            Some(Error::Unsupported)
        );
    }

    // RFC 4106, section 8.3: AES-GCM requires AUTH_NONE (0) as integrity transform ID.
    #[test]
    fn rfc4106_8_3_unit_builtin_new_gcm_invalid_auth_error() {
        assert_eq!(
            Builtin::new(ENCR_AES_GCM_16, 128, 2, &[0; 20]).err(),
            Some(Error::Unsupported)
        );
    }

    // RFC 4106, section 8.1: AES-128-GCM transform properties: iv_len = 8, icv_len = 16, block_len = 1.
    #[test]
    fn rfc4106_8_1_unit_builtin_aes128gcm_lengths() {
        let b = Builtin::new(ENCR_AES_GCM_16, 128, AUTH_NONE, &[0; 20]).unwrap();
        assert_eq!(b.iv_len(), 8);
        assert_eq!(b.icv_len(), 16);
        assert_eq!(b.block_len(), 1);
    }

    // RFC 4106, section 8.1: Helper constructors Outbound::aes128gcm and Inbound::aes128gcm create valid SAs.
    #[test]
    fn rfc4106_8_1_unit_outbound_inbound_aes128gcm_constructors() {
        let keymat = [0x42; 20];
        assert!(Outbound::<Builtin>::aes128gcm(0x1122_3344, &keymat).is_ok());
        assert!(Inbound::<Builtin>::aes128gcm(0x1122_3344, &keymat).is_ok());
    }

    // RFC 4303, section 2.1: Reserved SPI zero is rejected by aes128gcm constructors.
    #[test]
    fn rfc4106_8_1_unit_outbound_aes128gcm_reserved_spi_zero_error() {
        let keymat = [0x42; 20];
        assert_eq!(
            Outbound::<Builtin>::aes128gcm(0, &keymat).err(),
            Some(Error::Spi)
        );
        assert_eq!(
            Inbound::<Builtin>::aes128gcm(0, &keymat).err(),
            Some(Error::Spi)
        );
    }
}
