//! Generic payload header and payload chain, RFC 7296, section 3.2.

use crate::Error;

/// Encrypted payload type (RFC 7296, section 3.14).
pub const SK: u8 = 46;

/// First and last payload types of RFC 7296, section 3.2.
const FIRST_KNOWN: u8 = 33;
const LAST_KNOWN: u8 = 48;

/// Size of the generic payload header (RFC 7296, section 3.2).
pub(crate) const GENERIC_LEN: usize = 4;

/// One payload of the chain (RFC 7296, section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload<'a> {
    /// Payload type (RFC 7296, section 3.2).
    pub kind: u8,
    /// Critical bit; ignored for known types (RFC 7296, section 3.2).
    pub critical: bool,
    /// Next Payload field. For `SK` it is the type of the first inner
    /// payload (RFC 7296, section 3.14).
    pub next: u8,
    /// Body without the generic header (RFC 7296, section 3.2).
    pub data: &'a [u8],
}

/// Iterator over a payload chain, either of a clear message or of a
/// decrypted one (RFC 7296, sections 3.2 and 3.14).
///
/// Unknown non-critical payloads are skipped. A malformed message must be
/// rejected entirely (section 2.21.2), so drain the iterator before acting.
/// It ends after the first error.
#[derive(Debug, Clone)]
pub struct Payloads<'a> {
    kind: u8,
    rest: &'a [u8],
    done: bool,
}

impl<'a> Payloads<'a> {
    /// `first` is the type of the first payload; `body` holds exactly the
    /// chain, without padding (RFC 7296, sections 3.2 and 3.14).
    pub fn parse(first: u8, body: &'a [u8]) -> Self {
        Payloads {
            kind: first,
            rest: body,
            done: false,
        }
    }

    /// Reads one payload and advances (RFC 7296, section 3.2).
    fn take(&mut self) -> Result<Payload<'a>, Error> {
        let rest = self.rest;
        if rest.len() < GENERIC_LEN {
            return Err(Error::Malformed);
        }
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if len < GENERIC_LEN || len > rest.len() {
            return Err(Error::Malformed);
        }
        let payload = Payload {
            kind: self.kind,
            // Reserved bits are ignored (RFC 7296, section 3.2).
            critical: rest[1] & 0x80 != 0,
            next: rest[0],
            data: &rest[GENERIC_LEN..len],
        };
        self.rest = &rest[len..];
        // SK ends the chain and must be last (RFC 7296, section 3.14).
        self.kind = if payload.kind == SK { 0 } else { payload.next };
        Ok(payload)
    }
}

impl<'a> Iterator for Payloads<'a> {
    type Item = Result<Payload<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            // Next Payload zero ends the chain; no octets may follow
            // (RFC 7296, section 3.2).
            if self.kind == 0 {
                self.done = true;
                return (!self.rest.is_empty()).then_some(Err(Error::Malformed));
            }
            let item = self.take().and_then(|p| {
                let known = (FIRST_KNOWN..=LAST_KNOWN).contains(&p.kind);
                // RFC 7296, section 2.5.
                if !known && p.critical {
                    Err(Error::UnsupportedCritical(p.kind))
                } else {
                    Ok((known, p))
                }
            });
            match item {
                Ok((true, p)) => return Some(Ok(p)),
                Ok((false, _)) => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        None
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.2: Unit tests for private functions, methods, and constants in payload.rs

    #[test]
    fn rfc7296_sec3_2_private_take_method_success() {
        // RFC 7296, Section 3.2: Verify Payloads::take reads one payload and advances the slice
        let mut body = [0u8; 8];
        body[0] = 34; // Next: 34
        body[1] = 0x80; // Critical: true
        body[2..4].copy_from_slice(&8u16.to_be_bytes()); // Length: 8
        body[4..8].copy_from_slice(&[1, 2, 3, 4]);

        let mut payloads = Payloads::parse(33, &body);
        // Вызываем именно внутренний метод Payloads::take(&mut payloads)
        let payload = Payloads::take(&mut payloads).expect("take MUST succeed on valid 8-byte payload");

        assert_eq!(payload.kind, 33);
        assert_eq!(payload.next, 34);
        assert!(payload.critical);
        assert_eq!(payload.data, &[1, 2, 3, 4]);
        assert_eq!(payloads.kind, 34);
        assert!(payloads.rest.is_empty());
    }

    #[test]
    fn rfc7296_sec3_2_private_take_method_truncated_header() {
        // RFC 7296, Section 3.2: Payloads::take MUST return Error::Malformed if buffer < GENERIC_LEN (4)
        let short_body = [0u8; 2];
        let mut payloads = Payloads::parse(33, &short_body);

        let err = Payloads::take(&mut payloads).expect_err("take MUST fail when buffer < 4");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_2_private_take_method_invalid_length() {
        // RFC 7296, Section 3.2: Payloads::take MUST return Error::Malformed if payload length < 4
        let mut body = [0u8; 6];
        body[0] = 0;
        body[1] = 0;
        body[2..4].copy_from_slice(&2u16.to_be_bytes()); // Length 2 (< 4)

        let mut payloads = Payloads::parse(33, &body);
        let err = Payloads::take(&mut payloads).expect_err("take MUST fail when payload length < 4");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_2_private_generic_len_constant() {
        // RFC 7296, Section 3.2: Generic payload header size MUST be 4 octets
        assert_eq!(GENERIC_LEN, 4);
    }

    #[test]
    fn rfc7296_sec3_2_private_known_range_constants() {
        // RFC 7296, Section 3.2: First known RFC 7296 payload is 33 (SA), last is 48 (EAP)
        assert_eq!(FIRST_KNOWN, 33);
        assert_eq!(LAST_KNOWN, 48);
    }

    #[test]
    fn rfc7296_sec3_14_private_sk_constant() {
        // RFC 7296, Section 3.14: Encrypted payload SK constant MUST be 46
        assert_eq!(SK, 46);
    }
}

