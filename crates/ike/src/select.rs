//! Checking the SA payload of a response, RFC 7296, section 3.3.6: exactly
//! one proposal, the number of an offered one, and every transform taken from
//! that offer, at most once per type.

use ike_wire::sa::{self, Offer, Proposals};

use crate::Error;

/// The proposal the responder chose. Absent transform types are `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chosen<'a> {
    /// Proposal Num of the response (RFC 7296, section 3.3.1).
    pub num: u8,
    /// SPI of the responder: empty, 4 octets for ESP, 8 for IKE.
    pub spi: &'a [u8],
    /// Encryption algorithm id (RFC 7296, section 3.3.2).
    pub encr: u16,
    /// Key length in bits, `None` for a fixed-length cipher.
    pub key_bits: Option<u16>,
    /// Integrity algorithm id; `None` with an AEAD cipher.
    pub integ: Option<u16>,
    /// Pseudorandom function id; IKE only.
    pub prf: Option<u16>,
    /// Diffie-Hellman group id.
    pub dh: Option<u16>,
    /// ESN id; ESP only.
    pub esn: Option<u16>,
}

/// Checks the SA body of a response against `offers` that were sent and
/// returns the chosen proposal (RFC 7296, section 3.3.6).
///
/// `spi_len` is the size the responder's SPI must have: 0 in IKE_SA_INIT,
/// 4 for ESP, 8 for an IKE SA rekey (RFC 7296, section 3.3.1). The whole body
/// is parsed, so a damaged one is rejected even after the chosen proposal
/// (section 2.21.2).
pub fn response<'a>(
    body: &'a [u8],
    protocol: u8,
    spi_len: usize,
    offers: &[Offer],
) -> Result<Chosen<'a>, Error> {
    let mut proposals = Proposals::parse(body);
    let proposal = proposals.next().ok_or(Error::NotOne)??;
    if proposals.next().is_some() {
        return Err(Error::NotOne);
    }
    let offer = offers
        .iter()
        .find(|o| o.num == proposal.num && o.protocol == protocol)
        .filter(|_| proposal.protocol == protocol)
        .ok_or(Error::NotOffered)?;
    if proposal.spi.len() != spi_len {
        return Err(Error::SpiLength);
    }

    let mut chosen = Chosen {
        num: proposal.num,
        spi: proposal.spi,
        encr: 0,
        key_bits: None,
        integ: None,
        prf: None,
        dh: None,
        esn: None,
    };
    let mut have_encr = false;
    for transform in proposal.transforms {
        let t = transform?;
        // Unknown types, ids or attributes are not in the offer.
        if !offer.transforms.contains(&t) {
            return Err(Error::NotOffered);
        }
        let slot = match t.kind {
            sa::ENCR if !have_encr => {
                have_encr = true;
                chosen.encr = t.id;
                chosen.key_bits = t.key_bits;
                continue;
            }
            sa::ENCR => return Err(Error::Duplicate),
            sa::PRF => &mut chosen.prf,
            sa::INTEG => &mut chosen.integ,
            sa::DH => &mut chosen.dh,
            sa::ESN => &mut chosen.esn,
            _ => return Err(Error::NotOffered),
        };
        if slot.replace(t.id).is_some() {
            return Err(Error::Duplicate);
        }
    }

    // Types a proposal of this protocol needs (RFC 7296, section 3.3.2;
    // RFC 5282, section 8 for AEAD ciphers without an integrity transform).
    let aead = chosen.encr == sa::ENCR_AES_GCM_16;
    let complete = have_encr
        && (aead || chosen.integ.is_some())
        && if protocol == sa::PROTOCOL_IKE {
            chosen.prf.is_some() && chosen.dh.is_some()
        } else {
            chosen.esn.is_some()
        };
    if complete {
        Ok(chosen)
    } else {
        Err(Error::Missing)
    }
}
