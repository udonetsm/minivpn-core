//! Authentication payload body, RFC 7296, section 3.8. The data is neither
//! computed nor verified here.

use crate::Error;

/// Payload type of Authentication (RFC 7296, section 3.8).
pub const PAYLOAD: u8 = 39;

// Auth Methods (RFC 7296, section 3.8).
pub const RSA_SIGNATURE: u8 = 1;
pub const SHARED_KEY_MIC: u8 = 2;
// Registered by RFC 7427; its inner structure is part of `data`.
pub const DIGITAL_SIGNATURE: u8 = 14;

/// Auth Method and RESERVED (RFC 7296, section 3.8).
const FIXED_LEN: usize = 4;

/// Fields of an AUTH body (RFC 7296, section 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auth<'a> {
    /// Auth Method (RFC 7296, section 3.8).
    pub method: u8,
    /// Authentication Data (RFC 7296, section 2.15).
    pub data: &'a [u8],
}

impl<'a> Auth<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.8).
    /// Empty Authentication Data is `Malformed`.
    pub fn doit(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() <= FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.8).
        Ok(Auth {
            method: body[0],
            data: &body[FIXED_LEN..],
        })
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.8).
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
        // RESERVED is sent as zero (RFC 7296, section 3.8).
        out[..FIXED_LEN].copy_from_slice(&[self.method, 0, 0, 0]);
        out[FIXED_LEN..].copy_from_slice(self.data);
        Ok(len)
    }
}
