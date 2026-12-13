//! Minimal DER reader, ITU-T X.690 section 8 and 10. Single-octet tags,
//! definite lengths; enough for the structures of RFC 5280, section 4.1.

use crate::Error;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;

/// One tag-length-value triple.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// Content octets.
    pub value: &'a [u8],
    /// Tag, length and content: what a signature or a comparison covers.
    pub whole: &'a [u8],
}

/// Splits the first element off `input` (X.690, section 8.1).
pub fn take(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let [tag, first, ..] = *input else {
        return Err(Error::Malformed);
    };
    // High-tag-number form is not used by the structures read here.
    if tag & 0x1f == 0x1f {
        return Err(Error::Malformed);
    }
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        // Long form, at most four length octets; indefinite is not DER.
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return Err(Error::Malformed);
        }
        let octets = input.get(2..2 + count).ok_or(Error::Malformed)?;
        (
            octets.iter().fold(0usize, |n, &b| n << 8 | usize::from(b)),
            2 + count,
        )
    };
    let end = head.checked_add(len).ok_or(Error::Malformed)?;
    if end > input.len() {
        return Err(Error::Malformed);
    }
    Ok((
        Tlv {
            tag,
            value: &input[head..end],
            whole: &input[..end],
        },
        &input[end..],
    ))
}

/// Sequential reader over the content of a constructed element.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Reader { rest: content }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Tag of the next element, if any.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// Reads the next element of any tag.
    pub fn any(&mut self) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = take(self.rest)?;
        self.rest = rest;
        Ok(tlv)
    }

    /// Reads the next element, which must have `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, Error> {
        if self.peek() != Some(tag) {
            return Err(Error::Malformed);
        }
        self.any()
    }

    /// Reads the next element only if it has `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Fails if elements are left over.
    pub fn finish(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Reads a non-negative INTEGER that fits `u32`.
pub fn small_uint(tlv: &Tlv) -> Result<u32, Error> {
    if tlv.tag != INTEGER {
        return Err(Error::Malformed);
    }
    match tlv.value {
        [] => Err(Error::Malformed),
        [first, ..] if first & 0x80 != 0 => Err(Error::Malformed),
        v => {
            let v = if v.len() > 1 && v[0] == 0 { &v[1..] } else { v };
            if v.len() > 4 {
                return Err(Error::Malformed);
            }
            Ok(v.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)))
        }
    }
}
