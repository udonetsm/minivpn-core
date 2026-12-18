//! Nonce payload body, RFC 7296, section 3.9.

use crate::Error;

/// Payload type of Nonce (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 40;

/// Returns the nonce if its size is 16 to 256 octets
/// (RFC 7296, section 3.9). The body is the nonce itself, so the same call
/// checks an outgoing one.
pub fn parse(body: &[u8]) -> Result<&[u8], Error> {
    if (16..=256).contains(&body.len()) {
        Ok(body)
    } else {
        Err(Error::Malformed)
    }
}
