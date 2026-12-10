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
    pub fn doit(first: u8, body: &'a [u8]) -> Self {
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
