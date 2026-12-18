//! Security Association payload body, RFC 7296, section 3.3.
//!
//! Encoding only: which proposals to offer or accept is the caller's policy
//! (RFC 7296, sections 2.7 and 3.3.6).

use crate::Error;

/// Payload type of Security Association (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 33;

// Protocol IDs (RFC 7296, section 3.3.1).
pub const PROTOCOL_IKE: u8 = 1;
pub const PROTOCOL_ESP: u8 = 3;

// Transform types (RFC 7296, section 3.3.2).
pub const ENCR: u8 = 1;
pub const PRF: u8 = 2;
pub const INTEG: u8 = 3;
pub const DH: u8 = 4;
pub const ESN: u8 = 5;

// Transform IDs (RFC 7296, section 3.3.2).
pub const ENCR_AES_CBC: u16 = 12;
pub const PRF_HMAC_SHA1: u16 = 2;
pub const AUTH_HMAC_SHA1_96: u16 = 2;
pub const DH_MODP_2048: u16 = 14;
pub const ESN_NONE: u16 = 0;
// Registered by RFC 4106.
pub const ENCR_AES_GCM_16: u16 = 20;
// Registered by RFC 4868.
pub const PRF_HMAC_SHA2_256: u16 = 5;
pub const AUTH_HMAC_SHA2_256_128: u16 = 12;
// Registered by RFC 3526.
pub const DH_MODP_3072: u16 = 15;
// Registered by RFC 5903.
pub const DH_ECP_256: u16 = 19;

/// Fixed part of a Proposal or Transform substructure
/// (RFC 7296, sections 3.3.1 and 3.3.2).
const FIXED_LEN: usize = 8;
/// Size of a Type/Value attribute (RFC 7296, section 3.3.5).
const ATTR_LEN: usize = 4;
/// Attribute Format bit: set for Type/Value (RFC 7296, section 3.3.5).
const ATTR_TV: u16 = 0x8000;
/// Key Length attribute: type 14, Type/Value (RFC 7296, section 3.3.5).
const KEY_LENGTH: u16 = ATTR_TV | 14;
/// Last Substruc of a proposal that is not last (RFC 7296, section 3.3.1).
const MORE_PROPOSALS: u8 = 2;
/// Last Substruc of a transform that is not last (RFC 7296, section 3.3.2).
const MORE_TRANSFORMS: u8 = 3;

/// One transform (RFC 7296, section 3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transform {
    /// Transform Type (RFC 7296, section 3.3.2).
    pub kind: u8,
    /// Transform ID (RFC 7296, section 3.3.2).
    pub id: u16,
    /// Key Length attribute in bits (RFC 7296, section 3.3.5).
    pub key_bits: Option<u16>,
    /// An attribute was not understood or was repeated: the caller must not
    /// select this transform (RFC 7296, section 3.3.6).
    pub unsupported: bool,
}

impl Transform {
    /// A transform to send (RFC 7296, section 3.3.2).
    pub const fn new(kind: u8, id: u16, key_bits: Option<u16>) -> Self {
        Transform {
            kind,
            id,
            key_bits,
            unsupported: false,
        }
    }

    /// Parses one whole substructure (RFC 7296, section 3.3.2).
    fn parse(sub: &[u8]) -> Result<Self, Error> {
        // RESERVED octets are ignored (RFC 7296, section 3.3.2).
        let mut transform = Transform::new(sub[4], u16::from_be_bytes([sub[6], sub[7]]), None);
        let mut rest = &sub[FIXED_LEN..];
        // Data attributes (RFC 7296, section 3.3.5).
        while !rest.is_empty() {
            if rest.len() < ATTR_LEN {
                return Err(Error::Malformed);
            }
            let kind = u16::from_be_bytes([rest[0], rest[1]]);
            let value = u16::from_be_bytes([rest[2], rest[3]]);
            // For Type/Length/Value the second field is the value length.
            let size = if kind & ATTR_TV != 0 {
                ATTR_LEN
            } else {
                ATTR_LEN + usize::from(value)
            };
            rest = rest.get(size..).ok_or(Error::Malformed)?;
            if kind == KEY_LENGTH && transform.key_bits.is_none() {
                transform.key_bits = Some(value);
            } else {
                transform.unsupported = true;
            }
        }
        Ok(transform)
    }

    /// Octets on the wire (RFC 7296, sections 3.3.2 and 3.3.5).
    fn size(&self) -> usize {
        FIXED_LEN + self.key_bits.map_or(0, |_| ATTR_LEN)
    }
}

/// Iterator over the proposals of an SA body, in the sender's order of
/// preference (RFC 7296, section 3.3).
///
/// A malformed message must be rejected entirely (section 2.21.2), so drain
/// this iterator and every `Proposal::transforms` before acting. It ends
/// after the first error.
#[derive(Debug, Clone)]
pub struct Proposals<'a> {
    rest: &'a [u8],
    more: bool,
    done: bool,
}

/// One proposal (RFC 7296, section 3.3.1).
#[derive(Debug, Clone)]
pub struct Proposal<'a> {
    /// Proposal Num. In a response it names the accepted proposal
    /// (RFC 7296, section 3.3.1).
    pub num: u8,
    /// Protocol ID (RFC 7296, section 3.3.1).
    pub protocol: u8,
    /// SPI, empty in IKE_SA_INIT (RFC 7296, section 3.3.1).
    pub spi: &'a [u8],
    /// Transforms of this proposal (RFC 7296, section 3.3.2).
    pub transforms: Transforms<'a>,
}

impl<'a> Proposals<'a> {
    /// `body` is the SA body without the generic header. At least one
    /// proposal is required (RFC 7296, section 3.3).
    pub fn parse(body: &'a [u8]) -> Self {
        Proposals {
            rest: body,
            more: true,
            done: false,
        }
    }

    /// Reads one proposal and advances (RFC 7296, section 3.3.1).
        fn take(&mut self) -> Result<Proposal<'a>, Error> {
            let (sub, tail, more) = split(self.rest, MORE_PROPOSALS)?;
            let spi_end = FIXED_LEN + usize::from(sub[6]);
            let spi = sub.get(FIXED_LEN..spi_end).ok_or(Error::Malformed)?;
            self.rest = tail;
            self.more = more;
            Ok(Proposal {
                num: sub[4],
                protocol: sub[5],
                spi,
                transforms: Transforms {
                    rest: &sub[spi_end..],
                    left: sub[7],
                    more: true,
                    done: false,
                },
            })
        }
    }

impl<'a> Iterator for Proposals<'a> {
    type Item = Result<Proposal<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if !self.more {
            self.done = true;
            return (!self.rest.is_empty()).then_some(Err(Error::Malformed));
        }
        let item = self.take();
        if item.is_err() {
            self.done = true;
        }
        Some(item)
    }
}

/// Iterator over the transforms of one proposal (RFC 7296, section 3.3.2).
/// Unknown types are returned as they are (section 3.3.6). It ends after the
/// first error.
#[derive(Debug, Clone)]
pub struct Transforms<'a> {
    rest: &'a [u8],
    /// Transforms still expected by Num Transforms
    /// (RFC 7296, section 3.3.1).
    left: u8,
    more: bool,
    done: bool,
}

impl Transforms<'_> {
    /// Reads one transform and advances (RFC 7296, section 3.3.2).
    fn take(&mut self) -> Result<Transform, Error> {
        let (sub, tail, more) = split(self.rest, MORE_TRANSFORMS)?;
        // Num Transforms must agree with Last Substruc
        // (RFC 7296, sections 3.3.1 and 3.3.2).
        self.left = self.left.checked_sub(1).ok_or(Error::Malformed)?;
        if more == (self.left == 0) {
            return Err(Error::Malformed);
        }
        self.rest = tail;
        self.more = more;
        Transform::parse(sub)
    }
}

impl Iterator for Transforms<'_> {
    type Item = Result<Transform, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if !self.more {
            self.done = true;
            return (!self.rest.is_empty()).then_some(Err(Error::Malformed));
        }
        let item = self.take();
        if item.is_err() {
            self.done = true;
        }
        Some(item)
    }
}

/// Splits off one substructure and tells whether another one follows. Last
/// Substruc and the lengths must agree (RFC 7296, sections 3.3.1 and 3.3.2).
fn split(rest: &[u8], more_value: u8) -> Result<(&[u8], &[u8], bool), Error> {
    if rest.len() < FIXED_LEN {
        return Err(Error::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
    if len < FIXED_LEN || len > rest.len() {
        return Err(Error::Malformed);
    }
    let (sub, tail) = rest.split_at(len);
    let more = match sub[0] {
        0 => false,
        value if value == more_value => true,
        _ => return Err(Error::Malformed),
    };
    Ok((sub, tail, more))
}

/// One proposal to send (RFC 7296, section 3.3.1).
#[derive(Debug, Clone, Copy)]
pub struct Offer<'a> {
    /// Proposal Num: 1, 2, ... in an offer, the accepted number in a
    /// response. Set by the caller (RFC 7296, section 3.3.1).
    pub num: u8,
    /// Protocol ID (RFC 7296, section 3.3.1).
    pub protocol: u8,
    /// SPI, may be empty (RFC 7296, section 3.3.1).
    pub spi: &'a [u8],
    /// In order of preference within each type (RFC 7296, section 3.3).
    pub transforms: &'a [Transform],
}

impl Offer<'_> {
    /// Checks the field limits and returns Proposal Length
    /// (RFC 7296, section 3.3.1).
    fn size(&self) -> Result<u16, Error> {
        let count = self.transforms.len();
        if count == 0
            || count > usize::from(u8::MAX)
            || self.spi.len() > usize::from(u8::MAX)
            || self.transforms.iter().any(|t| t.unsupported)
        {
            return Err(Error::Malformed);
        }
        // Bounded by the checks above, so the sum cannot overflow.
        let transforms: usize = self.transforms.iter().map(Transform::size).sum();
        u16::try_from(FIXED_LEN + self.spi.len() + transforms).map_err(|_| Error::Malformed)
    }

    /// Writes the proposal into `out`, exactly `size` octets
    /// (RFC 7296, sections 3.3.1 and 3.3.2).
    fn write(&self, out: &mut [u8], more: bool) {
        let spi_end = FIXED_LEN + self.spi.len();
        head(out, if more { MORE_PROPOSALS } else { 0 });
        out[4] = self.num;
        out[5] = self.protocol;
        // Both fit in one octet, checked by `size`.
        out[6] = self.spi.len() as u8;
        out[7] = self.transforms.len() as u8;
        out[FIXED_LEN..spi_end].copy_from_slice(self.spi);
        let mut at = spi_end;
        for (i, t) in self.transforms.iter().enumerate() {
            let sub = &mut out[at..at + t.size()];
            let last = i + 1 == self.transforms.len();
            head(sub, if last { 0 } else { MORE_TRANSFORMS });
            sub[4] = t.kind;
            // RESERVED is sent as zero (RFC 7296, section 3.3.2).
            sub[5] = 0;
            sub[6..FIXED_LEN].copy_from_slice(&t.id.to_be_bytes());
            if let Some(bits) = t.key_bits {
                sub[8..10].copy_from_slice(&KEY_LENGTH.to_be_bytes());
                sub[10..12].copy_from_slice(&bits.to_be_bytes());
            }
            at += sub.len();
        }
    }
}

/// Writes Last Substruc, RESERVED and the length, which is the size of `sub`
/// (RFC 7296, sections 3.3.1 and 3.3.2).
fn head(sub: &mut [u8], last_substruc: u8) {
    let len = sub.len() as u16;
    sub[0] = last_substruc;
    sub[1] = 0;
    sub[2..4].copy_from_slice(&len.to_be_bytes());
}

/// Writes an SA body into `out` and returns its size
/// (RFC 7296, section 3.3).
///
/// No proposals, a proposal without transforms, an `unsupported` transform or
/// a field overflow are `Malformed`. On error `out` is not changed.
pub fn write(offers: &[Offer], out: &mut [u8]) -> Result<usize, Error> {
    if offers.is_empty() {
        return Err(Error::Malformed);
    }
    let mut len = 0usize;
    for offer in offers {
        len = len
            .checked_add(usize::from(offer.size()?))
            .ok_or(Error::BufferTooSmall)?;
    }
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    let mut at = 0;
    for (i, offer) in offers.iter().enumerate() {
        let end = at + usize::from(offer.size()?);
        offer.write(&mut out[at..end], i + 1 < offers.len());
        at = end;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.3: Unit tests for private functions, methods, and internal structures in sa.rs

    #[test]
    fn rfc7296_sec3_3_private_constants_verification() {
        // RFC 7296, Section 3.3.1 & 3.3.2 & 3.3.5: Verify private constants
        assert_eq!(FIXED_LEN, 8);
        assert_eq!(ATTR_LEN, 4);
        assert_eq!(ATTR_TV, 0x8000);
        assert_eq!(KEY_LENGTH, 0x800E);
        assert_eq!(MORE_PROPOSALS, 2);
        assert_eq!(MORE_TRANSFORMS, 3);
    }

    #[test]
    fn rfc7296_sec3_3_2_private_transform_size_calculation() {
        // RFC 7296, Section 3.3.2: Transform size with and without key_bits attribute
        let t_no_key = Transform::new(ENCR, ENCR_AES_CBC, None);
        assert_eq!(t_no_key.size(), 8); // Fixed len 8

        let t_with_key = Transform::new(ENCR, ENCR_AES_CBC, Some(256));
        assert_eq!(t_with_key.size(), 12); // Fixed len 8 + ATTR_LEN 4
    }

    #[test]
    fn rfc7296_sec3_3_2_private_transform_parse_valid() {
        // RFC 7296, Section 3.3.2: Private Transform::parse helper method
        let sub = [0, 0, 0, 12, 1, 0, 0, 12, 0x80, 0x0e, 0x01, 0x00]; // ENCR AES-CBC 256 bits
        let transform = Transform::parse(&sub).expect("Parsing valid transform bytes MUST succeed");

        assert_eq!(transform.kind, ENCR);
        assert_eq!(transform.id, ENCR_AES_CBC);
        assert_eq!(transform.key_bits, Some(256));
        assert!(!transform.unsupported);
    }

    #[test]
    fn rfc7296_sec3_3_2_private_transform_parse_truncated_attribute() {
        // RFC 7296, Section 3.3.5: Truncated attribute (< 4 octets) MUST return Error::Malformed
        let sub = [0, 0, 0, 10, 1, 0, 0, 12, 0x80, 0x0e]; // Only 2 attribute bytes
        let err = Transform::parse(&sub).expect_err("Truncated attribute MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_3_private_split_helper_success() {
        // RFC 7296, Section 3.3: Test private `split` function with valid substructure
        let data = [2, 0, 0, 8, 1, 1, 0, 1, 0, 0, 0, 8, 1, 0, 0, 12];
        let (sub, tail, more) = split(&data, MORE_PROPOSALS).expect("Split MUST succeed");

        assert_eq!(sub, &data[..8]);
        assert_eq!(tail, &data[8..]);
        assert!(more);
    }

    #[test]
    fn rfc7296_sec3_3_private_split_helper_short_buffer() {
        // RFC 7296, Section 3.3: `split` on buffer < 8 octets MUST return Error::Malformed
        let short_data = [0u8; 5];
        let err = split(&short_data, MORE_PROPOSALS).expect_err("Split on short buffer MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_3_private_head_helper_serialization() {
        // RFC 7296, Section 3.3: Test private `head` helper function
        let mut buf = [0xFFu8; 8];
        head(&mut buf, MORE_PROPOSALS);

        assert_eq!(buf[0], MORE_PROPOSALS); // Last Substruc = 2
        assert_eq!(buf[1], 0); // RESERVED = 0
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 8); // Substructure length = 8
    }

    #[test]
    fn rfc7296_sec3_3_1_private_offer_size_calculation() {
        // RFC 7296, Section 3.3.1: Offer::size calculation
        let transforms = [
            Transform::new(ENCR, ENCR_AES_CBC, Some(256)), // 12 octets
            Transform::new(PRF, PRF_HMAC_SHA2_256, None),    // 8 octets
        ];
        let offer = Offer {
            num: 1,
            protocol: PROTOCOL_IKE,
            spi: &[],
            transforms: &transforms,
        };

        // FIXED_LEN (8) + SPI len (0) + 12 + 8 = 28 octets
        assert_eq!(offer.size().unwrap(), 28);
    }

    #[test]
    fn rfc7296_sec3_3_1_private_offer_size_unsupported_rejection() {
        // RFC 7296, Section 3.3.6: Offer::size with unsupported transform returns Error::Malformed
        let mut bad_transform = Transform::new(ENCR, ENCR_AES_CBC, Some(128));
        bad_transform.unsupported = true;
        let offer = Offer {
            num: 1,
            protocol: PROTOCOL_IKE,
            spi: &[],
            transforms: &[bad_transform],
        };

        assert_eq!(offer.size().expect_err("Unsupported transform MUST fail size check"), Error::Malformed);
    }
}
