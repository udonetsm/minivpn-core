//! Identification payload body, RFC 7296, section 3.5.

use crate::Error;

/// Payload type of IDi (RFC 7296, section 3.5).
pub const PAYLOAD_I: u8 = 35;
/// Payload type of IDr (RFC 7296, section 3.5).
pub const PAYLOAD_R: u8 = 36;

// ID Types (RFC 7296, section 3.5).
pub const ID_IPV4_ADDR: u8 = 1;
pub const ID_FQDN: u8 = 2;
pub const ID_RFC822_ADDR: u8 = 3;
pub const ID_IPV6_ADDR: u8 = 5;
pub const ID_DER_ASN1_DN: u8 = 9;
pub const ID_KEY_ID: u8 = 11;

/// ID Type and RESERVED (RFC 7296, section 3.5).
const FIXED_LEN: usize = 4;

/// Fields of an IDi or IDr body (RFC 7296, section 3.5).
///
/// AUTH covers the received body including RESERVED (section 2.15), so the
/// caller keeps the raw body for that and does not rebuild it from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id<'a> {
    /// ID Type (RFC 7296, section 3.5).
    pub kind: u8,
    /// Identification Data (RFC 7296, section 3.5).
    pub data: &'a [u8],
}

impl<'a> Id<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.5).
    /// Empty data or an address of a wrong size is `Malformed`.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() <= FIXED_LEN {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.5).
        let id = Id {
            kind: body[0],
            data: &body[FIXED_LEN..],
        };
        id.check()?;
        Ok(id)
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.5). A terminator (NUL, CR, LF) in an FQDN or
    /// e-mail address is `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.check()?;
        if self.data.is_empty() {
            return Err(Error::Malformed);
        }
        let len = self
            .data
            .len()
            .checked_add(FIXED_LEN)
            .ok_or(Error::BufferTooSmall)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        // RESERVED is sent as zero (RFC 7296, section 3.5).
        out[..FIXED_LEN].copy_from_slice(&[self.kind, 0, 0, 0]);
        out[FIXED_LEN..].copy_from_slice(self.data);
        Ok(len)
    }
    //// Address types have a fixed size, and text types must not contain terminators (RFC 7296, section 3.5).
     fn check(&self) -> Result<(), Error> {
         let text = matches!(self.kind, ID_FQDN | ID_RFC822_ADDR);
         if text && self.data.iter().any(|b| b"\0\r\n".contains(b)) {
             return Err(Error::Malformed);
         }
         match (self.kind, self.data.len()) {
             (ID_IPV4_ADDR, n) if n != 4 => Err(Error::Malformed),
             (ID_IPV6_ADDR, n) if n != 16 => Err(Error::Malformed),
             _ => Ok(()),
         }
     }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_5_fixed_len_constant() {
        // RFC 7296, Section 3.5: ID Type (1 octet) + RESERVED (3 octets) = 4 octets fixed header
        assert_eq!(FIXED_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_5_private_check_valid_addresses() {
        // RFC 7296, Section 3.5: Private check() validation for correct IPv4 (4 octets), IPv6 (16 octets), and other types
        let id_v4 = Id {
            kind: ID_IPV4_ADDR,
            data: &[192, 168, 1, 1],
        };
        assert!(id_v4.check().is_ok());

        let id_v6 = Id {
            kind: ID_IPV6_ADDR,
            data: &[0u8; 16],
        };
        assert!(id_v6.check().is_ok());

        let id_fqdn = Id {
            kind: ID_FQDN,
            data: b"example.com",
        };
        assert!(id_fqdn.check().is_ok());
    }

    #[test]
    fn rfc7296_sec3_5_private_check_invalid_ipv4_len() {
        // RFC 7296, Section 3.5: Private check() MUST return Error::Malformed for IPv4 address data length != 4
        let id_short = Id {
            kind: ID_IPV4_ADDR,
            data: &[1, 2, 3],
        };
        assert_eq!(id_short.check(), Err(Error::Malformed));

        let id_long = Id {
            kind: ID_IPV4_ADDR,
            data: &[1, 2, 3, 4, 5],
        };
        assert_eq!(id_long.check(), Err(Error::Malformed));
    }

    #[test]
    fn rfc7296_sec3_5_private_check_invalid_ipv6_len() {
        // RFC 7296, Section 3.5: Private check() MUST return Error::Malformed for IPv6 address data length != 16
        let id_short = Id {
            kind: ID_IPV6_ADDR,
            data: &[0u8; 15],
        };
        assert_eq!(id_short.check(), Err(Error::Malformed));

        let id_long = Id {
            kind: ID_IPV6_ADDR,
            data: &[0u8; 17],
        };
        assert_eq!(id_long.check(), Err(Error::Malformed));
    }
}
