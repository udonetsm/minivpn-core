//! Traffic Selector payload body, RFC 7296, section 3.13.
//!
//! Encoding only: narrowing and its verification are the caller's policy
//! (RFC 7296, section 2.9).

use crate::Error;

/// Payload type of TSi (RFC 7296, section 3.2).
pub const PAYLOAD_I: u8 = 44;
/// Payload type of TSr (RFC 7296, section 3.2).
pub const PAYLOAD_R: u8 = 45;

/// TS Type of an IPv4 address range (RFC 7296, section 3.13.1).
const TS_IPV4_ADDR_RANGE: u8 = 7;
/// Number of TSs and RESERVED (RFC 7296, section 3.13).
const FIXED_LEN: usize = 4;
/// TS Type, IP Protocol ID, Selector Length and ports
/// (RFC 7296, section 3.13.1).
const HEAD_LEN: usize = 8;
/// Size of an IPv4 selector (RFC 7296, section 3.13.1).
const IPV4_LEN: usize = 16;

/// Addresses of a selector (RFC 7296, section 3.13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    /// Inclusive IPv4 range (RFC 7296, section 3.13.1).
    V4 { start: [u8; 4], end: [u8; 4] },
    /// A TS Type not decoded here, carried so the caller can skip it
    /// (RFC 7296, section 3.13.1).
    Other(u8),
}

/// One Traffic Selector (RFC 7296, section 3.13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selector {
    /// IP Protocol ID, zero for any (RFC 7296, section 3.13.1).
    pub protocol: u8,
    /// Start Port (RFC 7296, section 3.13.1).
    pub start_port: u16,
    /// End Port (RFC 7296, section 3.13.1).
    pub end_port: u16,
    /// Address range (RFC 7296, section 3.13.1).
    pub range: Range,
}

impl Selector {
    /// All protocols and ports of an IPv4 range
    /// (RFC 7296, section 3.13.1).
    pub const fn ipv4(start: [u8; 4], end: [u8; 4]) -> Self {
        Selector {
            protocol: 0,
            start_port: 0,
            end_port: u16::MAX,
            range: Range::V4 { start, end },
        }
    }

    /// Parses one whole substructure (RFC 7296, section 3.13.1).
    fn parse(sub: &[u8]) -> Result<Self, Error> {
        let range = match sub[0] {
            TS_IPV4_ADDR_RANGE if sub.len() == IPV4_LEN => Range::V4 {
                start: [sub[8], sub[9], sub[10], sub[11]],
                end: [sub[12], sub[13], sub[14], sub[15]],
            },
            TS_IPV4_ADDR_RANGE => return Err(Error::Malformed),
            other => Range::Other(other),
        };
        Ok(Selector {
            protocol: sub[1],
            start_port: u16::from_be_bytes([sub[4], sub[5]]),
            end_port: u16::from_be_bytes([sub[6], sub[7]]),
            range,
        })
    }
}

/// Iterator over the selectors of a TSi or TSr body
/// (RFC 7296, section 3.13).
///
/// A malformed message must be rejected entirely (section 2.21.2), so drain
/// the iterator before acting. It ends after the first error.
#[derive(Debug, Clone)]
pub struct Selectors<'a> {
    rest: &'a [u8],
    /// Selectors still expected by Number of TSs
    /// (RFC 7296, section 3.13).
    left: u8,
    done: bool,
}

impl<'a> Selectors<'a> {
    /// `body` is the TS body without the generic header. No selectors is
    /// `Malformed` (RFC 7296, section 3.13).
    pub fn doit(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() < FIXED_LEN || body[0] == 0 {
            return Err(Error::Malformed);
        }
        // RESERVED is ignored (RFC 7296, section 3.13).
        Ok(Selectors {
            rest: &body[FIXED_LEN..],
            left: body[0],
            done: false,
        })
    }

    /// Reads one selector and advances (RFC 7296, section 3.13.1).
    fn take(&mut self) -> Result<Selector, Error> {
        let rest = self.rest;
        if rest.len() < HEAD_LEN {
            return Err(Error::Malformed);
        }
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if len < HEAD_LEN || len > rest.len() {
            return Err(Error::Malformed);
        }
        let (sub, tail) = rest.split_at(len);
        // Number of TSs must agree with the length
        // (RFC 7296, section 3.13).
        self.left -= 1;
        if (self.left == 0) != tail.is_empty() {
            return Err(Error::Malformed);
        }
        self.rest = tail;
        self.done = self.left == 0;
        Selector::parse(sub)
    }
}

impl Iterator for Selectors<'_> {
    type Item = Result<Selector, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.take();
        self.done |= item.is_err();
        Some(item)
    }
}

/// Writes a TSi or TSr body into `out` and returns its size
/// (RFC 7296, section 3.13).
///
/// No selectors, more than 255 or a `Range::Other` are `Malformed`. On error
/// `out` is not changed.
pub fn write(selectors: &[Selector], out: &mut [u8]) -> Result<usize, Error> {
    let count = u8::try_from(selectors.len()).map_err(|_| Error::Malformed)?;
    if count == 0 || selectors.iter().any(|s| matches!(s.range, Range::Other(_))) {
        return Err(Error::Malformed);
    }
    let len = FIXED_LEN + selectors.len() * IPV4_LEN;
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    // RESERVED is sent as zero (RFC 7296, section 3.13).
    out[..FIXED_LEN].copy_from_slice(&[count, 0, 0, 0]);
    let subs = out[FIXED_LEN..].chunks_exact_mut(IPV4_LEN);
    for (s, sub) in selectors.iter().zip(subs) {
        // Every range is V4, checked above.
        if let Range::V4 { start, end } = s.range {
            sub[0] = TS_IPV4_ADDR_RANGE;
            sub[1] = s.protocol;
            sub[2..4].copy_from_slice(&(IPV4_LEN as u16).to_be_bytes());
            sub[4..6].copy_from_slice(&s.start_port.to_be_bytes());
            sub[6..HEAD_LEN].copy_from_slice(&s.end_port.to_be_bytes());
            sub[HEAD_LEN..12].copy_from_slice(&start);
            sub[12..].copy_from_slice(&end);
        }
    }
    Ok(len)
}
