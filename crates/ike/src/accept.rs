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
    for proposal in Proposals::parse(body) {
        for transform in proposal?.transforms {
            transform?;
        }
    }
    for proposal in Proposals::parse(body) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use ike_wire::sa::{self as wire_sa, Offer, Transform};

    fn encode_offers(offers: &[Offer]) -> ([u8; 512], usize) {
        let mut buf = [0u8; 512];
        let len = wire_sa::write(offers, &mut buf).unwrap();
        (buf, len)
    }

    // RFC 7296, Section 3.3.6: Proposal Substructure and Choice Attributes.
    // Choice struct MUST support Debug, Clone, Copy, PartialEq, and Eq traits.
    #[test]
    fn rfc7296_section_3_3_6_choice_struct_and_traits() {
        let spi = [0x01, 0x02, 0x03, 0x04];
        let choice1 = Choice {
            num: 1,
            spi: &spi,
            encr: wire_sa::ENCR_AES_CBC,
            key_bits: 128,
            integ: Some(wire_sa::AUTH_HMAC_SHA2_256_128),
            prf: Some(wire_sa::PRF_HMAC_SHA2_256),
            dh: Some(wire_sa::DH_MODP_2048),
            esn: None,
        };
        let choice2 = choice1;
        let choice3 = choice1.clone();
        assert_eq!(choice1, choice2);
        assert_eq!(choice1, choice3);
        assert_eq!(choice1.num, 1);
        assert_eq!(choice1.spi, &[0x01, 0x02, 0x03, 0x04]);
    }

    // RFC 7296, Section 3.3.6: Attribute Negotiation & Transform Encoding.
    // transforms() MUST write CBC cipher transforms (ENCR, PRF, INTEG, DH) and return exact count.
    #[test]
    fn rfc7296_section_3_3_6_choice_transforms_ike_cbc() {
        let spi = [0x11; 8];
        let choice = Choice {
            num: 1,
            spi: &spi,
            encr: wire_sa::ENCR_AES_CBC,
            key_bits: 256,
            integ: Some(wire_sa::AUTH_HMAC_SHA2_256_128),
            prf: Some(wire_sa::PRF_HMAC_SHA2_256),
            dh: Some(wire_sa::DH_MODP_2048),
            esn: None,
        };
        let mut out = [Transform::new(0, 0, None); 5];
        let count = choice.transforms(&mut out);
        assert_eq!(count, 4);
        assert_eq!(out[0].kind, wire_sa::ENCR);
        assert_eq!(out[0].id, wire_sa::ENCR_AES_CBC);
        assert_eq!(out[0].key_bits, Some(256));
        assert_eq!(out[1].kind, wire_sa::PRF);
        assert_eq!(out[1].id, wire_sa::PRF_HMAC_SHA2_256);
        assert_eq!(out[2].kind, wire_sa::INTEG);
        assert_eq!(out[2].id, wire_sa::AUTH_HMAC_SHA2_256_128);
        assert_eq!(out[3].kind, wire_sa::DH);
        assert_eq!(out[3].id, wire_sa::DH_MODP_2048);
    }

    // RFC 7296, Section 3.3.6 & RFC 5282, Section 8: Combined-Mode AEAD Cipher Transforms.
    // transforms() for AEAD (AES-GCM) MUST omit integrity transform and write ENCR, DH, ESN.
    #[test]
    fn rfc7296_section_3_3_6_choice_transforms_esp_gcm_aead() {
        let spi = [0xaa, 0xbb, 0xcc, 0xdd];
        let choice = Choice {
            num: 2,
            spi: &spi,
            encr: wire_sa::ENCR_AES_GCM_16,
            key_bits: 128,
            integ: None,
            prf: None,
            dh: Some(wire_sa::DH_MODP_3072),
            esn: Some(wire_sa::ESN_NONE),
        };
        let mut out = [Transform::new(0, 0, None); 5];
        let count = choice.transforms(&mut out);
        assert_eq!(count, 3);
        assert_eq!(out[0].kind, wire_sa::ENCR);
        assert_eq!(out[0].id, wire_sa::ENCR_AES_GCM_16);
        assert_eq!(out[1].kind, wire_sa::DH);
        assert_eq!(out[1].id, wire_sa::DH_MODP_3072);
        assert_eq!(out[2].kind, wire_sa::ESN);
        assert_eq!(out[2].id, wire_sa::ESN_NONE);
    }

    // RFC 7296, Section 3.3.6: Proposal Selection by Responder.
    // request() MUST accept the first matching proposal offered by initiator.
    #[test]
    fn rfc7296_section_3_3_6_request_ike_first_matching_proposal() {
        let transforms = [
            Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
            Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
            Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
            Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
        ];
        let offer = Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_IKE,
            spi: &[0x01; 8],
            transforms: &transforms,
        };
        let (buf, len) = encode_offers(&[offer]);
        let choice = request(&buf[..len], wire_sa::PROTOCOL_IKE, 8, None).expect("proposal accepted");
        assert_eq!(choice.num, 1);
        assert_eq!(choice.encr, wire_sa::ENCR_AES_CBC);
        assert_eq!(choice.key_bits, 128);
        assert_eq!(choice.prf, Some(wire_sa::PRF_HMAC_SHA2_256));
        assert_eq!(choice.integ, Some(wire_sa::AUTH_HMAC_SHA2_256_128));
        assert_eq!(choice.dh, Some(wire_sa::DH_MODP_2048));
    }

        // RFC 7296, Section 1.2 & Section 3.3.6: Diffie-Hellman Group Preference.
        // evaluate() MUST select matching ke_group among multiple offered DH transforms in a proposal.
        #[test]
        fn rfc7296_section_1_2_request_ike_ke_group_preference() {
            let transforms = [
                Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
                Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
                Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
                Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
                Transform::new(wire_sa::DH, wire_sa::DH_MODP_3072, None),
            ];
            let offer = Offer {
                num: 1,
                protocol: wire_sa::PROTOCOL_IKE,
                spi: &[0x01; 8],
                transforms: &transforms,
            };
            let (buf, len) = encode_offers(&[offer]);
            // Pass ke_group = Some(DH_MODP_3072) (15)
            let choice = request(&buf[..len], wire_sa::PROTOCOL_IKE, 8, Some(wire_sa::DH_MODP_3072))
                .expect("matching DH group chosen");
            assert_eq!(choice.num, 1);
            assert_eq!(choice.dh, Some(wire_sa::DH_MODP_3072));
    }

    // RFC 7296, Section 3.3.6: Reject Unacceptable Proposals.
    // request() MUST return Error::NotOffered when no offered proposal is acceptable.
    #[test]
    fn rfc7296_section_3_3_6_request_not_offered_error() {
        let transforms = [
            Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
        ];
        let offer = Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_IKE,
            spi: &[0x01; 8],
            transforms: &transforms,
        };
        let (buf, len) = encode_offers(&[offer]);
        let res = request(&buf[..len], wire_sa::PROTOCOL_IKE, 8, None);
        assert_eq!(res.err(), Some(Error::NotOffered));
    }

    // RFC 7296, Section 2.21.2: Wire Payload Parsing Error Handling.
    // request() MUST return wire parsing error when payload bytes are truncated or invalid.
    #[test]
    fn rfc7296_section_2_21_2_request_wire_malformed_error() {
        let invalid_buf = [0xff, 0x00, 0x00, 0x04];
        let res = request(&invalid_buf, wire_sa::PROTOCOL_IKE, 8, None);
        assert!(matches!(res, Err(Error::Wire(_))));
    }

    // RFC 5282, Section 8 & RFC 7296, Section 3.3.2: AEAD Cipher Evaluation.
    // evaluate() MUST accept AES-GCM-16 without integrity algorithm and set integ to None.
    #[test]
    fn rfc7296_section_3_3_2_evaluate_aead_gcm_without_integrity() {
        let transforms = [
            Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_GCM_16, Some(256)),
            Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
            Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
        ];
        let offer = Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_IKE,
            spi: &[0x01; 8],
            transforms: &transforms,
        };
        let (buf, len) = encode_offers(&[offer]);
        let proposal = Proposals::parse(&buf[..len]).next().unwrap().unwrap();
        let choice = evaluate(&proposal, wire_sa::PROTOCOL_IKE, None)
            .expect("evaluation successful")
            .expect("acceptable choice");
        assert_eq!(choice.encr, wire_sa::ENCR_AES_GCM_16);
        assert_eq!(choice.key_bits, 256);
        assert_eq!(choice.integ, None);
    }

    // RFC 7296, Section 3.3.2: Non-AEAD CBC Cipher Integrity Requirement.
    // evaluate() MUST return None when AES-CBC is offered without an integrity transform.
    #[test]
    fn rfc7296_section_3_3_2_evaluate_cbc_requires_integrity() {
        let transforms = [
            Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
            Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
            Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
        ];
        let offer = Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_IKE,
            spi: &[0x01; 8],
            transforms: &transforms,
        };
        let (buf, len) = encode_offers(&[offer]);
        let proposal = Proposals::parse(&buf[..len]).next().unwrap().unwrap();
        let choice = evaluate(&proposal, wire_sa::PROTOCOL_IKE, None).unwrap();
        assert!(choice.is_none());
    }

    // RFC 7296, Section 3.3.2: PRF Algorithm Validation.
    // prf_ok() MUST accept PRF_HMAC_SHA1 and PRF_HMAC_SHA2_256, and reject others.
    #[test]
    fn rfc7296_section_3_3_2_prf_ok_validation() {
        assert!(prf_ok(wire_sa::PRF_HMAC_SHA1));
        assert!(prf_ok(wire_sa::PRF_HMAC_SHA2_256));
        assert!(!prf_ok(99));
        assert!(!prf_ok(0));
        assert!(!prf_ok(999));
    }

    // RFC 7296, Section 3.3.2: Integrity Algorithm Validation.
    // integ_ok() MUST accept AUTH_HMAC_SHA1_96 and AUTH_HMAC_SHA2_256_128, and reject others.
    #[test]
    fn rfc7296_section_3_3_2_integ_ok_validation() {
        assert!(integ_ok(wire_sa::AUTH_HMAC_SHA1_96));
        assert!(integ_ok(wire_sa::AUTH_HMAC_SHA2_256_128));
        assert!(!integ_ok(0));
        assert!(!integ_ok(999));
    }

    // RFC 7296, Section 3.3.2 & Appendix B: Diffie-Hellman Group Validation.
    // dh_ok() MUST accept DH_MODP_2048, DH_MODP_3072, and DH_ECP_256, and reject unsupported groups.
    #[test]
    fn rfc7296_section_3_3_2_dh_ok_validation() {
        assert!(dh_ok(wire_sa::DH_MODP_2048));
        assert!(dh_ok(wire_sa::DH_MODP_3072));
        assert!(dh_ok(wire_sa::DH_ECP_256));
        assert!(!dh_ok(0));
        assert!(!dh_ok(1));
        assert!(!dh_ok(2));
        assert!(!dh_ok(999));
    }
}
