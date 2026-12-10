//! IKE header, RFC 7296, section 3.1.

use crate::Error;

/// Size of the fixed header (RFC 7296, section 3.1).
pub const HEADER_LEN: usize = 28;

/// Major version of IKEv2 (RFC 7296, section 3.1).
const MAJOR_VERSION: u8 = 2;

/// Fields of the IKE header (RFC 7296, section 3.1).
///
/// Version and Length are validated by `doit` and not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// IKE SA Initiator's SPI (RFC 7296, section 3.1).
    pub spi_i: [u8; 8],
    /// IKE SA Responder's SPI (RFC 7296, section 3.1).
    pub spi_r: [u8; 8],
    /// Type of the first payload (RFC 7296, section 3.2).
    pub next_payload: u8,
    /// Exchange Type (RFC 7296, section 3.1).
    pub exchange_type: u8,
    /// Flags, unmodified; undefined bits are to be ignored
    /// (RFC 7296, section 3.1).
    pub flags: u8,
    /// Message ID (RFC 7296, section 2.2).
    pub message_id: u32,
}

impl Header {
    /// Parses the header of `msg`, one whole IKE message. The payloads
    /// start at `msg[HEADER_LEN..]` (RFC 7296, section 3.1).
    pub fn doit(msg: &[u8]) -> Result<Header, Error> {
        if msg.len() < HEADER_LEN {
            return Err(Error::Malformed);
        }
        // The minor version is ignored (RFC 7296, section 3.1).
        let major = msg[17] >> 4;
        if major != MAJOR_VERSION {
            return Err(Error::Version(major));
        }
        // Length covers header and payloads (RFC 7296, section 3.1).
        if u32::from_be_bytes(array(msg, 24)) as usize != msg.len() {
            return Err(Error::Malformed);
        }
        Ok(Header {
            spi_i: array(msg, 0),
            spi_r: array(msg, 8),
            next_payload: msg[16],
            exchange_type: msg[18],
            flags: msg[19],
            message_id: u32::from_be_bytes(array(msg, 20)),
        })
    }

    /// Writes the header into `out`, `HEADER_LEN` octets. Next Payload and
    /// Length are left zero for the builder (RFC 7296, section 3.1).
    pub(crate) fn write(&self, out: &mut [u8]) {
        out.fill(0);
        out[..8].copy_from_slice(&self.spi_i);
        out[8..16].copy_from_slice(&self.spi_r);
        // Minor version is sent as zero (RFC 7296, section 3.1).
        out[17] = MAJOR_VERSION << 4;
        out[18] = self.exchange_type;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.message_id.to_be_bytes());
    }
}

/// Copies a fixed field; the caller has checked the header length
/// (RFC 7296, section 3.1).
fn array<const N: usize>(msg: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&msg[at..at + N]);
    out
}
