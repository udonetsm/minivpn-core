//! Tunnel mode payload: removal of TFC padding (RFC 4303, section 2.7).

use crate::{Error, Opened};

/// Next Header of an inner IPv4 packet.
const IPV4: u8 = 4;
/// Next Header of an inner IPv6 packet.
const IPV6: u8 = 41;
/// Minimal IPv4 header (RFC 791, section 3.1).
const IPV4_HEADER: usize = 20;
/// Fixed IPv6 header (RFC 8200, section 3).
const IPV6_HEADER: usize = 40;

impl<'a> Opened<'a> {
    /// Cuts the payload to the length announced by the inner IP header, which
    /// drops TFC padding (RFC 4303, section 2.7). Payloads that are not IP
    /// are returned unchanged.
    pub fn inner_packet(&self) -> Result<&'a [u8], Error> {
        let data = self.payload;
        let total = match self.next_header {
            IPV4 if data.len() >= IPV4_HEADER && data[0] >> 4 == 4 => {
                let total = usize::from(u16::from_be_bytes([data[2], data[3]]));
                Some(total).filter(|&n| n >= IPV4_HEADER)
            }
            IPV6 if data.len() >= IPV6_HEADER && data[0] >> 4 == 6 => {
                Some(IPV6_HEADER + usize::from(u16::from_be_bytes([data[4], data[5]])))
            }
            IPV4 | IPV6 => None,
            _ => return Ok(data),
        };
        total.and_then(|n| data.get(..n)).ok_or(Error::Malformed)
    }
}
