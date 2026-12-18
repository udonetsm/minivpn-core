//! Keys of a Child SA (one ESP pair), RFC 7296, section 2.17.

use crate::{Error, KeyLens, Prf};

/// Inputs of KEYMAT besides SK_d (RFC 7296, section 2.17).
#[derive(Debug, Clone, Copy)]
pub struct ChildSeed<'a> {
    /// g^ir (new) of CREATE_CHILD_SA, padded to the group length; `None`
    /// without a Diffie-Hellman exchange.
    pub shared: Option<&'a [u8]>,
    /// IKE_SA_INIT nonces for the first Child SA, else those of
    /// CREATE_CHILD_SA.
    pub ni: &'a [u8],
    pub nr: &'a [u8],
}

/// Keys of both directions, borrowed from the caller's buffer
/// (RFC 7296, section 2.17).
///
/// `i` is data from the initiator of the exchange that created this Child SA
/// to its responder, whoever initiated the IKE SA.
#[derive(Clone, Copy)]
pub struct ChildKeys<'a> {
    pub encr_i: &'a [u8],
    pub integ_i: &'a [u8],
    pub encr_r: &'a [u8],
    pub integ_r: &'a [u8],
}

impl<'a> ChildKeys<'a> {
    /// Octets `derive` needs in `out` (RFC 7296, section 2.17).
    pub const fn size(lens: KeyLens) -> usize {
        lens.encr.saturating_add(lens.integ).saturating_mul(2)
    }

    /// KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr) (RFC 7296, section 2.17).
    /// `prf` and `sk_d` belong to the IKE SA, `lens` to the Child SA.
    pub fn derive(
        prf: Prf,
        sk_d: &[u8],
        seed: ChildSeed,
        lens: KeyLens,
        out: &'a mut [u8],
        ) -> Result<Self, Error> {
            if !(16..=256).contains(&seed.ni.len())
                || !(16..=256).contains(&seed.nr.len())
            {
                return Err(Error::Nonce);
            }

        let out = out
            .get_mut(..Self::size(lens))
            .ok_or(Error::BufferTooSmall)?;
        // An absent shared secret adds no octets.
        let parts: [&[u8]; 3] = [seed.shared.unwrap_or(&[]), seed.ni, seed.nr];
        prf.plus(sk_d, &parts, out)?;
        // Initiator to responder first; in each SA the encryption key, then
        // the integrity key.
        let (encr_i, rest) = out.split_at(lens.encr);
        let (integ_i, rest) = rest.split_at(lens.integ);
        let (encr_r, integ_r) = rest.split_at(lens.encr);
        Ok(ChildKeys {
            encr_i,
            integ_i,
            encr_r,
            integ_r,
        })
    }
}
