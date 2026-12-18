//! Configuration payload body, RFC 7296, section 3.15.

use crate::Error;

/// Payload type of Configuration (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 47;

// CFG Types (RFC 7296, section 3.15).
pub const CFG_REQUEST: u8 = 1;
pub const CFG_REPLY: u8 = 2;

// Attribute Types (RFC 7296, section 3.15.1).
pub const INTERNAL_IP4_ADDRESS: u16 = 1;
pub const INTERNAL_IP4_DNS: u16 = 3;

/// CFG Type and RESERVED (RFC 7296, section 3.15).
const FIXED_LEN: usize = 4;
/// Attribute Type and Length (RFC 7296, section 3.15.1).
const ATTR_HEAD_LEN: usize = 4;
/// Attribute Type without the reserved bit (RFC 7296, section 3.15.1).
const TYPE_MASK: u16 = 0x7fff;

/// One configuration attribute (RFC 7296, section 3.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// Attribute Type; unknown ones are ignored by the caller
    /// (RFC 7296, section 3.15).
    pub kind: u16,
    /// Value, empty in a plain request (RFC 7296, section 3.15.1).
    pub value: &'a [u8],
}

/// Fields of a CP body (RFC 7296, section 3.15).
#[derive(Debug, Clone)]
pub struct Cp<'a> {
    /// CFG Type (RFC 7296, section 3.15).
    pub kind: u8,
    /// Attributes in wire order (RFC 7296, section 3.15.1).
    pub attributes: Attributes<'a>,
}

impl<'a> Cp<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.15).
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.15).
        Ok(Cp {
            kind: body[0],
            attributes: Attributes {
                rest: &body[FIXED_LEN..],
            },
        })
    }
}

/// Iterator over configuration attributes (RFC 7296, section 3.15.1).
///
/// A malformed message must be rejected entirely (section 2.21.2), so drain
/// the iterator before acting. It ends after the first error.
#[derive(Debug, Clone)]
pub struct Attributes<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<Attribute<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        // Taking `rest` ends the iteration on error.
        let rest = core::mem::take(&mut self.rest);
        if rest.is_empty() {
            return None;
        }
        if rest.len() < ATTR_HEAD_LEN {
            return Some(Err(Error::Malformed));
        }
        let end = ATTR_HEAD_LEN + usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let Some(value) = rest.get(ATTR_HEAD_LEN..end) else {
            return Some(Err(Error::Malformed));
        };
        self.rest = &rest[end..];
        Some(Ok(Attribute {
            // The reserved bit is ignored (RFC 7296, section 3.15.1).
            kind: u16::from_be_bytes([rest[0], rest[1]]) & TYPE_MASK,
            value,
        }))
    }
}

/// Writes a CP body of CFG Type `kind` into `out` and returns its size
/// (RFC 7296, sections 3.15 and 3.15.1).
///
/// An attribute type over 15 bits or a value over 65535 octets is
/// `Malformed`. On error `out` is not changed.
pub fn write(kind: u8, attributes: &[Attribute], out: &mut [u8]) -> Result<usize, Error> {
    let mut len = FIXED_LEN;
    for a in attributes {
        if a.kind > TYPE_MASK || a.value.len() > usize::from(u16::MAX) {
            return Err(Error::Malformed);
        }
        len = len
            .checked_add(ATTR_HEAD_LEN + a.value.len())
            .ok_or(Error::BufferTooSmall)?;
    }
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    // RESERVED is sent as zero (RFC 7296, section 3.15).
    out[..FIXED_LEN].copy_from_slice(&[kind, 0, 0, 0]);
    let mut at = FIXED_LEN;
    for a in attributes {
        let value_at = at + ATTR_HEAD_LEN;
        let end = value_at + a.value.len();
        out[at..at + 2].copy_from_slice(&a.kind.to_be_bytes());
        // Fits, checked above.
        out[at + 2..value_at].copy_from_slice(&(a.value.len() as u16).to_be_bytes());
        out[value_at..end].copy_from_slice(a.value);
        at = end;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_15_fixed_len_constant() {
        // RFC 7296, Section 3.15: Fixed CP header (1 byte CFG Type + 3 bytes RESERVED) is 4 octets
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_15_1_attr_head_len_constant() {
        // RFC 7296, Section 3.15.1: Attribute header (2 bytes Type + 2 bytes Length) is 4 octets
        assert_eq!(ATTR_HEAD_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_15_1_type_mask_constant() {
        // RFC 7296, Section 3.15.1: Bit 0 is Reserved (R bit); 15 bits Attribute Type mask is 0x7FFF
        assert_eq!(TYPE_MASK, 0x7fff);
    }

    #[test]
    fn rfc7296_sec3_15_1_type_mask_reserved_bit_clearing() {
        // RFC 7296, Section 3.15.1: Bitwise AND with TYPE_MASK MUST strip the Reserved (0x8000) bit
        assert_eq!(0x8001u16 & TYPE_MASK, 1);
        assert_eq!(0x7FFFu16 & TYPE_MASK, 0x7FFF);
        assert_eq!(0xFFFFu16 & TYPE_MASK, 0x7FFF);
    }
}
