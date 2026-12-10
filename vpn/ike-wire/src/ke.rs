//! Key Exchange payload body, RFC 7296, section 3.4.

use crate::Error;

/// Payload type of Key Exchange (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 34;

/// Group number and RESERVED (RFC 7296, section 3.4).
const FIXED_LEN: usize = 4;

/// Fields of a KE body (RFC 7296, section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ke<'a> {
    /// Diffie-Hellman Group Num (RFC 7296, section 3.4).
    pub group: u16,
    /// Key Exchange Data. Its length depends on the group and is checked by
    /// the caller (RFC 7296, section 3.4).
    pub data: &'a [u8],
}

impl<'a> Ke<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.4).
    /// Empty Key Exchange Data is `Malformed`.
    pub fn doit(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() <= FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.4).
        Ok(Ke {
            group: u16::from_be_bytes([body[0], body[1]]),
            data: &body[FIXED_LEN..],
        })
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.4).
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.data.is_empty() {
            return Err(Error::Malformed);
        }
        let len = self
            .data
            .len()
            .checked_add(FIXED_LEN)
            .ok_or(Error::BufferTooSmall)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[..2].copy_from_slice(&self.group.to_be_bytes());
        out[2..FIXED_LEN].fill(0);
        out[FIXED_LEN..].copy_from_slice(self.data);
        Ok(len)
    }
}
