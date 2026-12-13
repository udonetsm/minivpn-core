//! Delete payload body, RFC 7296, section 3.11.

use crate::Error;

/// Payload type of Delete (RFC 7296, section 3.2).
pub const PAYLOAD: u8 = 42;

// Protocol IDs (RFC 7296, section 3.11).
pub const PROTOCOL_IKE: u8 = 1;
pub const PROTOCOL_AH: u8 = 2;
pub const PROTOCOL_ESP: u8 = 3;

/// Protocol ID, SPI Size and Num of SPIs (RFC 7296, section 3.11).
const FIXED_LEN: usize = 4;
/// Size of an AH or ESP SPI (RFC 7296, section 3.11).
const SPI_LEN: usize = 4;

/// Fields of a Delete body (RFC 7296, section 3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delete<'a> {
    /// The IKE SA of this message; its SPI is in the header, so none is
    /// listed (RFC 7296, section 3.11).
    Ike,
    /// Child SAs of one protocol (RFC 7296, section 3.11).
    Child {
        /// `PROTOCOL_AH` or `PROTOCOL_ESP` (RFC 7296, section 3.11).
        protocol: u8,
        /// Inbound SPIs of the sender (RFC 7296, section 1.4.1).
        spis: &'a [[u8; SPI_LEN]],
    },
}

impl<'a> Delete<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.11).
    /// An unknown protocol or inconsistent sizes are `Malformed`.
    pub fn doit(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < FIXED_LEN {
            return Err(Error::Malformed);
        }
        let (fixed, rest) = body.split_at(FIXED_LEN);
        let size = usize::from(fixed[1]);
        let count = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
        match fixed[0] {
            PROTOCOL_IKE if size == 0 && count == 0 && rest.is_empty() => Ok(Delete::Ike),
            protocol @ (PROTOCOL_AH | PROTOCOL_ESP) if size == SPI_LEN => {
                let (spis, tail) = rest.as_chunks::<SPI_LEN>();
                if !tail.is_empty() || spis.len() != count {
                    return Err(Error::Malformed);
                }
                Ok(Delete::Child { protocol, spis })
            }
            _ => Err(Error::Malformed),
        }
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.11). A protocol other than AH or ESP, no SPIs or
    /// more than 65535 of them in `Child` are `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let (protocol, size, spis): (u8, usize, &[[u8; SPI_LEN]]) = match *self {
            Delete::Ike => (PROTOCOL_IKE, 0, &[]),
            Delete::Child { protocol, spis } => {
                if !matches!(protocol, PROTOCOL_AH | PROTOCOL_ESP) || spis.is_empty() {
                    return Err(Error::Malformed);
                }
                (protocol, SPI_LEN, spis)
            }
        };
        let count = u16::try_from(spis.len()).map_err(|_| Error::Malformed)?;
        let len = FIXED_LEN + spis.len() * SPI_LEN;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[0] = protocol;
        out[1] = size as u8;
        out[2..FIXED_LEN].copy_from_slice(&count.to_be_bytes());
        out[FIXED_LEN..].copy_from_slice(spis.as_flattened());
        Ok(len)
    }
}
