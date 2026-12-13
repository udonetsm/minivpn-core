//! Choosing a proposal of a request we answer, RFC 7296, sections 2.7 and
//! 3.3.6: exactly one proposal, exactly one transform of each type, all of
//! them among those this crate can run.

use ike_wire::sa::{self, Proposal, Proposals, Transform};

use crate::Error;

/// The proposal this side picked from a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice<'a> {
    /// Proposal Num of the request; the response repeats it
    /// (RFC 7296, section 3.3.6).
    pub num: u8,
    /// The SPI of the requester (RFC 7296, section 3.3.1).
    pub spi: &'a [u8],
    /// Encryption algorithm id.
    pub encr: u16,
    /// Key length in bits.
    pub key_bits: u16,
    /// Integrity algorithm id; `None` with an AEAD cipher.
    pub integ: Option<u16>,
    /// Pseudorandom function id; IKE only.
    pub prf: Option<u16>,
    /// Diffie-Hellman group id, if the proposal has one.
    pub dh: Option<u16>,
    /// ESN id; ESP only.
    pub esn: Option<u16>,
}

impl Choice<'_> {
    /// Writes the transforms of the response into `out` and returns their
    /// number: one of each type (RFC 7296, section 3.3.6).
    pub fn transforms(&self, out: &mut [Transform; 5]) -> usize {
        let mut n = 0;
        let mut push = |t: Transform| {
            out[n] = t;
            n += 1;
        };
        push(Transform::new(sa::ENCR, self.encr, Some(self.key_bits)));
        if let Some(id) = self.prf {
            push(Transform::new(sa::PRF, id, None));
        }
        if let Some(id) = self.integ {
            push(Transform::new(sa::INTEG, id, None));
        }
        if let Some(id) = self.dh {
            push(Transform::new(sa::DH, id, None));
        }
        if let Some(id) = self.esn {
            push(Transform::new(sa::ESN, id, None));
        }
        n
    }
}

/// Picks a proposal of the SA body `body` of a request for `protocol` with
/// an SPI of `spi_len` octets (RFC 7296, section 3.3.6).
///
/// The first acceptable proposal wins, as the requester orders them by
/// preference. Within it the first supported transform of each type wins,
/// except for the DH group: the group of the KE payload (`ke_group`) is
/// taken if the proposal has it, so that no INVALID_KE_PAYLOAD round is
/// needed (RFC 7296, section 1.2). The whole body is parsed first
/// (section 2.21.2). No acceptable proposal is `NotOffered`.
pub fn request<'a>(
    body: &'a [u8],
    protocol: u8,
    spi_len: usize,
    ke_group: Option<u16>,
) -> Result<Choice<'a>, Error> {
    for proposal in Proposals::doit(body) {
        for transform in proposal?.transforms {
            transform?;
        }
    }
    for proposal in Proposals::doit(body) {
        let proposal = proposal?;
        if proposal.protocol == protocol && proposal.spi.len() == spi_len {
            if let Some(choice) = evaluate(&proposal, protocol, ke_group)? {
                return Ok(choice);
            }
        }
    }
    Err(Error::NotOffered)
}

/// The choice inside one proposal, `None` if it lacks a needed type.
fn evaluate<'a>(
    proposal: &Proposal<'a>,
    protocol: u8,
    ke_group: Option<u16>,
) -> Result<Option<Choice<'a>>, Error> {
    let (mut prf, mut integ, mut dh, mut esn) = (None, None, None, None);
    for t in proposal.transforms.clone() {
        let t = t?;
        if t.unsupported {
            continue;
        }
        match t.kind {
            sa::PRF if prf.is_none() && prf_ok(t.id) => prf = Some(t.id),
            sa::INTEG if integ.is_none() && integ_ok(t.id) => integ = Some(t.id),
            sa::DH if dh_ok(t.id) && (dh.is_none() || ke_group == Some(t.id)) => dh = Some(t.id),
            sa::ESN if esn.is_none() && t.id == sa::ESN_NONE => esn = Some(t.id),
            _ => {}
        }
    }
    // The first cipher that can be completed: AES-CBC needs an integrity
    // transform, AES-GCM must not have one (RFC 7296, section 3.3.2;
    // RFC 5282, section 8).
    let mut cipher = None;
    for t in proposal.transforms.clone() {
        let t = t?;
        let bits = match t.key_bits {
            Some(b @ (128 | 256)) if t.kind == sa::ENCR && !t.unsupported => b,
            _ => continue,
        };
        let aead = t.id == sa::ENCR_AES_GCM_16;
        if (t.id == sa::ENCR_AES_CBC && integ.is_some()) || aead {
            cipher = Some((t.id, bits, aead));
            break;
        }
    }
    let Some((encr, key_bits, aead)) = cipher else {
        return Ok(None);
    };
    let complete = if protocol == sa::PROTOCOL_IKE {
        prf.is_some() && dh.is_some()
    } else {
        esn.is_some()
    };
    Ok(complete.then_some(Choice {
        num: proposal.num,
        spi: proposal.spi,
        encr,
        key_bits,
        integ: if aead { None } else { integ },
        prf: if protocol == sa::PROTOCOL_IKE {
            prf
        } else {
            None
        },
        dh,
        esn: if protocol == sa::PROTOCOL_IKE {
            None
        } else {
            esn
        },
    }))
}

fn prf_ok(id: u16) -> bool {
    matches!(id, sa::PRF_HMAC_SHA1 | sa::PRF_HMAC_SHA2_256)
}

fn integ_ok(id: u16) -> bool {
    matches!(id, sa::AUTH_HMAC_SHA1_96 | sa::AUTH_HMAC_SHA2_256_128)
}

fn dh_ok(id: u16) -> bool {
    matches!(id, sa::DH_MODP_2048 | sa::DH_MODP_3072 | sa::DH_ECP_256)
}
