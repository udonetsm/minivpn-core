//! Message and payload chain builders, RFC 7296, sections 3.1, 3.2, 3.14.

use crate::payload::GENERIC_LEN;
use crate::{Error, Header, Sk, HEADER_LEN, SK};

/// Offset of Next Payload in the IKE header (RFC 7296, section 3.1).
const FIRST_NEXT_AT: usize = 16;
/// Offset of Length in the IKE header (RFC 7296, section 3.1).
const LENGTH_AT: usize = 24;

/// Writes one message, clear or ending in `SK`, into the caller's buffer
/// (RFC 7296, sections 3.1, 3.2 and 3.14).
#[derive(Debug)]
pub struct Builder<'a> {
    out: &'a mut [u8],
    /// Octets of the message so far.
    len: usize,
    /// Offset of the Next Payload field to set (RFC 7296, section 3.2).
    link: usize,
}

impl<'a> Builder<'a> {
    /// Starts a message (RFC 7296, section 3.1). `header.next_payload` is
    /// ignored: the builder links the chain itself. A short buffer is
    /// reported by `doit` or `finish`.
    pub fn new(out: &'a mut [u8], header: &Header) -> Self {
        if let Some(fixed) = out.get_mut(..HEADER_LEN) {
            header.write(fixed);
        }
        Builder {
            out,
            len: HEADER_LEN,
            link: FIRST_NEXT_AT,
        }
    }

    /// Appends one payload with the critical bit clear (RFC 7296,
    /// section 3.2). `data` is the body without the generic header.
    ///
    /// Type zero, `SK` (RFC 7296, section 3.14) and a body that overflows
    /// Payload Length are `Malformed`. On error nothing is changed.
    pub fn doit(&mut self, kind: u8, data: &[u8]) -> Result<(), Error> {
        let end = append(self.out, self.len, kind, data)?;
        self.out[self.link] = kind;
        self.link = self.len;
        self.len = end;
        Ok(())
    }

    /// Appends `SK` as the last payload, sets Length and returns the layout;
    /// `icv.end` is the message size (RFC 7296, section 3.14).
    ///
    /// `first` is the type of the first inner payload, zero if none.
    /// `data_len` counts the inner payloads, Padding and Pad Length. IV,
    /// ciphertext and checksum are zeroed for the caller to fill; both
    /// lengths are already final, as the checksum covers them.
    pub fn finish_sk(
        mut self,
        first: u8,
        iv_len: usize,
        data_len: usize,
        icv_len: usize,
    ) -> Result<Sk, Error> {
        // Pad Length takes at least one octet (RFC 7296, section 3.14).
        if data_len == 0 {
            return Err(Error::Malformed);
        }
        let size = GENERIC_LEN
            .checked_add(iv_len)
            .and_then(|n| n.checked_add(data_len))
            .and_then(|n| n.checked_add(icv_len))
            .ok_or(Error::Malformed)?;
        let field = u16::try_from(size).map_err(|_| Error::Malformed)?;
        let start = self.len;
        let end = start.checked_add(size).ok_or(Error::BufferTooSmall)?;
        let payload = self.out.get_mut(start..end).ok_or(Error::BufferTooSmall)?;
        payload.fill(0);
        // Next Payload of `SK` names the first inner payload
        // (RFC 7296, section 3.14).
        payload[0] = first;
        payload[2..GENERIC_LEN].copy_from_slice(&field.to_be_bytes());
        self.out[self.link] = SK;
        self.len = end;
        self.finish()?;
        Ok(Sk::at(
            first,
            start + GENERIC_LEN,
            iv_len,
            data_len,
            icv_len,
        ))
    }

    /// Sets Length and returns the message size (RFC 7296, section 3.1).
    pub fn finish(self) -> Result<usize, Error> {
        let total = u32::try_from(self.len).map_err(|_| Error::Malformed)?;
        if self.out.len() < self.len {
            return Err(Error::BufferTooSmall);
        }
        self.out[LENGTH_AT..HEADER_LEN].copy_from_slice(&total.to_be_bytes());
        Ok(self.len)
    }
}

/// Writes a payload chain without an IKE header: the content of `SK` before
/// encryption (RFC 7296, sections 3.2 and 3.14).
#[derive(Debug)]
pub struct Chain<'a> {
    out: &'a mut [u8],
    /// Octets of the chain so far.
    len: usize,
    /// Type of the first payload, zero if none (RFC 7296, section 3.14).
    first: u8,
    /// Offset of the last payload, whose first octet is Next Payload
    /// (RFC 7296, section 3.2).
    last: Option<usize>,
}

impl<'a> Chain<'a> {
    /// Starts an empty chain (RFC 7296, section 3.2).
    pub fn new(out: &'a mut [u8]) -> Self {
        Chain {
            out,
            len: 0,
            first: 0,
            last: None,
        }
    }

    /// Appends one payload; same rules as `Builder::doit`
    /// (RFC 7296, section 3.2).
    pub fn doit(&mut self, kind: u8, data: &[u8]) -> Result<(), Error> {
        let end = append(self.out, self.len, kind, data)?;
        match self.last {
            Some(at) => self.out[at] = kind,
            None => self.first = kind,
        }
        self.last = Some(self.len);
        self.len = end;
        Ok(())
    }

    /// Returns the first payload type, for `Builder::finish_sk`, and the
    /// chain size (RFC 7296, section 3.14).
    pub fn finish(self) -> (u8, usize) {
        (self.first, self.len)
    }
}

/// Writes one payload at `start` and returns its end; Next Payload is left
/// zero (RFC 7296, section 3.2). On error nothing is changed.
fn append(out: &mut [u8], start: usize, kind: u8, data: &[u8]) -> Result<usize, Error> {
    if kind == 0 || kind == SK {
        return Err(Error::Malformed);
    }
    let size = data
        .len()
        .checked_add(GENERIC_LEN)
        .ok_or(Error::Malformed)?;
    let field = u16::try_from(size).map_err(|_| Error::Malformed)?;
    let end = start.checked_add(size).ok_or(Error::BufferTooSmall)?;
    let payload = out.get_mut(start..end).ok_or(Error::BufferTooSmall)?;
    // Next Payload stays zero until another payload follows; the reserved
    // bits are zero (RFC 7296, section 3.2).
    payload[..2].fill(0);
    payload[2..GENERIC_LEN].copy_from_slice(&field.to_be_bytes());
    payload[GENERIC_LEN..].copy_from_slice(data);
    Ok(end)
}
