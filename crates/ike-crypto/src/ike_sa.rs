//! Keys of the IKE SA, RFC 7296, sections 2.14 and 2.18.

use crate::{Error, KeyLens, Prf};

/// Longest nonce (RFC 7296, section 3.9).
const NONCE_MAX: usize = 256;

/// Public values of the exchange that creates the IKE SA: IKE_SA_INIT, or
/// CREATE_CHILD_SA on rekey (RFC 7296, sections 2.14 and 2.18).
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// Nonce of the exchange initiator, without the payload header.
    pub ni: &'a [u8],
    /// Nonce of the exchange responder, without the payload header.
    pub nr: &'a [u8],
    /// Initiator SPI of the new IKE SA.
    pub spi_i: &'a [u8; 8],
    /// Responder SPI of the new IKE SA.
    pub spi_r: &'a [u8; 8],
}

/// SKEYSEED = prf(Ni | Nr, g^ir) of the initial exchange
/// (RFC 7296, section 2.14). Writes into `out` and returns the size.
///
/// `shared` is g^ir, already padded to the group length. The 64-bit nonce rule
/// concerns only AES-XCBC and AES-CMAC, which are not supported.
pub fn skeyseed(
    prf: Prf,
    ni: &[u8],
    nr: &[u8],
    shared: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    if ni.len() < 16 || ni.len() > NONCE_MAX
        || nr.len() < 16 || nr.len() > NONCE_MAX
    {
        return Err(Error::Nonce);
    }
    // The PRF key has to be contiguous.
    let mut key = [0u8; 2 * NONCE_MAX];
    let end = ni.len() + nr.len();
    key[..ni.len()].copy_from_slice(ni);
    key[ni.len()..end].copy_from_slice(nr);
    prf.evaluate(&key[..end], &[shared], out)
}

/// SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr) of an IKE SA rekey
/// (RFC 7296, section 2.18). Writes into `out` and returns the size.
///
/// `old_prf` is the PRF of the old IKE SA; the keys are then derived with
/// `IkeKeys::derive` and the PRF of the new one.
pub fn skeyseed_rekey(
    old_prf: Prf,
    old_sk_d: &[u8],
    shared: &[u8],
    ni: &[u8],
    nr: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    if old_sk_d.len() != old_prf.out_len() {
        return Err(Error::KeyLength);
    }
    if ni.len() < 16 || ni.len() > NONCE_MAX
        || nr.len() < 16 || nr.len() > NONCE_MAX
    {
        return Err(Error::Nonce);
    }
    old_prf.evaluate(old_sk_d, &[shared, ni, nr], out)
}

/// The seven secrets of an IKE SA, borrowed from the caller's buffer
/// (RFC 7296, section 2.14). `i` protects or authenticates what the original
/// initiator of this IKE SA sends, `r` the other direction.
#[derive(Clone, Copy)]
pub struct IkeKeys<'a> {
    pub sk_d: &'a [u8],
    pub sk_ai: &'a [u8],
    pub sk_ar: &'a [u8],
    pub sk_ei: &'a [u8],
    pub sk_er: &'a [u8],
    pub sk_pi: &'a [u8],
    pub sk_pr: &'a [u8],
}

impl<'a> IkeKeys<'a> {
    /// Octets `derive` needs in `out` (RFC 7296, section 2.14).
    pub const fn size(prf: Prf, lens: KeyLens) -> usize {
        let sides = lens.integ.saturating_add(lens.encr).saturating_mul(2);
        sides.saturating_add(3 * prf.out_len())
    }

    /// prf+(SKEYSEED, Ni | Nr | SPIi | SPIr), cut in the order of
    /// RFC 7296, section 2.14. `prf` and `lens` belong to the new IKE SA.
    pub fn derive(
        prf: Prf,
        skeyseed: &[u8],
        exchange: Exchange,
        lens: KeyLens,
        out: &'a mut [u8],
     ) -> Result<Self, Error> {
        if skeyseed.len() != prf.out_len() {
            return Err(Error::KeyLength);
        }
        if exchange.ni.len() < 16 || exchange.ni.len() > NONCE_MAX
            || exchange.nr.len() < 16 || exchange.nr.len() > NONCE_MAX
        {
            return Err(Error::Nonce);
        }
        let out = out
            .get_mut(..Self::size(prf, lens))
            .ok_or(Error::BufferTooSmall)?;
        let seed: [&[u8]; 4] = [exchange.ni, exchange.nr, exchange.spi_i, exchange.spi_r];
        prf.plus(skeyseed, &seed, out)?;
        // SK_d, SK_pi and SK_pr have the preferred key size of the PRF.
        let (sk_d, rest) = out.split_at(prf.out_len());
        let (sk_ai, rest) = rest.split_at(lens.integ);
        let (sk_ar, rest) = rest.split_at(lens.integ);
        let (sk_ei, rest) = rest.split_at(lens.encr);
        let (sk_er, rest) = rest.split_at(lens.encr);
        let (sk_pi, sk_pr) = rest.split_at(prf.out_len());
        Ok(IkeKeys {
            sk_d,
            sk_ai,
            sk_ar,
            sk_ei,
            sk_er,
            sk_pi,
            sk_pr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_9_private_nonce_max_is_256() {
        // RFC 7296, Section 3.9: The private nonce maximum MUST be 256 octets.
        assert_eq!(NONCE_MAX, 256);
    }

    #[test]
    fn rfc7296_sec2_13_private_ike_keys_size_aead() {
        // RFC 7296, Section 2.13: AEAD key material has no integrity key.
        let prf = Prf::HmacSha256;
        let lens = KeyLens {
            encr: 20,
            integ: 0,
        };

        assert_eq!(
            IkeKeys::size(prf, lens),
            32 + 20 + 20 + 32 + 32
        );
    }

    #[test]
    fn rfc7296_sec2_13_private_ike_keys_size_prefers_prf_output_for_sk_keys() {
        // RFC 7296, Section 2.13: SK_d, SK_pi, and SK_pr use the PRF preferred length.
        let prf = Prf::HmacSha1;
        let lens = KeyLens {
            encr: 16,
            integ: 16,
        };

        assert_eq!(
            IkeKeys::size(prf, lens),
            20 + 16 + 16 + 16 + 16 + 20 + 20
        );
    }
}