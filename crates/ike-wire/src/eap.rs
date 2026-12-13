//! EAP payload body, RFC 7296, section 3.16. The body is one EAP message;
//! EAP methods are not interpreted here.

use crate::Error;

/// Payload type of EAP (RFC 7296, section 3.16).
pub const PAYLOAD: u8 = 48;

// Codes (RFC 7296, section 3.16).
pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

/// Identity type (RFC 7296, section 3.16).
pub const TYPE_IDENTITY: u8 = 1;

/// Code, Identifier and Length (RFC 7296, section 3.16).
const HEAD_LEN: usize = 4;

/// Fields of an EAP message (RFC 7296, section 3.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eap<'a> {
    /// Code (RFC 7296, section 3.16).
    pub code: u8,
    /// Identifier; a response repeats the one of its request, which is up to
    /// the caller (RFC 7296, section 3.16).
    pub identifier: u8,
    /// Type, present only in a Request or Response (RFC 7296, section 3.16).
    pub kind: Option<u8>,
    /// Type_Data, empty without a Type (RFC 7296, section 3.16).
    pub data: &'a [u8],
}

impl<'a> Eap<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.16).
    ///
    /// `Malformed`: Length differs from the body size, unknown Code, a
    /// Request or Response without Type, or a longer Success or Failure.
    pub fn doit(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < HEAD_LEN
            || usize::from(u16::from_be_bytes([body[2], body[3]])) != body.len()
        {
            return Err(Error::Malformed);
        }
        let (kind, data) = match (body[0], &body[HEAD_LEN..]) {
            (REQUEST | RESPONSE, [kind, data @ ..]) => (Some(*kind), data),
            (SUCCESS | FAILURE, rest @ []) => (None, rest),
            _ => return Err(Error::Malformed),
        };
        Ok(Eap {
            code: body[0],
            identifier: body[1],
            kind,
            data,
        })
    }

    /// Writes the message into `out` and returns its size
    /// (RFC 7296, section 3.16). Fields that `doit` would not produce, or a
    /// message over 65535 octets, are `Malformed`.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let valid = match (self.code, self.kind) {
            (REQUEST | RESPONSE, Some(_)) => true,
            (SUCCESS | FAILURE, None) => self.data.is_empty(),
            _ => false,
        };
        if !valid {
            return Err(Error::Malformed);
        }
        let data_at = HEAD_LEN + usize::from(self.kind.is_some());
        let len = data_at
            .checked_add(self.data.len())
            .ok_or(Error::Malformed)?;
        let wire_len = u16::try_from(len).map_err(|_| Error::Malformed)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[0] = self.code;
        out[1] = self.identifier;
        out[2..HEAD_LEN].copy_from_slice(&wire_len.to_be_bytes());
        if let Some(kind) = self.kind {
            out[HEAD_LEN] = kind;
        }
        out[data_at..].copy_from_slice(self.data);
        Ok(len)
    }
}
