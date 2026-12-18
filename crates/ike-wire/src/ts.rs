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
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.13 & 3.13.1: Unit tests for private constants and functions in ts.rs

    #[test]
    fn rfc7296_sec3_13_private_constants_verification() {
        // RFC 7296, Section 3.13.1: TS Type for IPv4 Address Range is 7
        assert_eq!(TS_IPV4_ADDR_RANGE, 7);
        // RFC 7296, Section 3.13: Header size of TS payload body (Count + 3 RESERVED octets) is 4
        assert_eq!(FIXED_LEN, 4);
        // RFC 7296, Section 3.13.1: Fixed header size of a Traffic Selector substructure is 8
        assert_eq!(HEAD_LEN, 8);
        // RFC 7296, Section 3.13.1: Total size of an IPv4 Traffic Selector substructure is 16
        assert_eq!(IPV4_LEN, 16);
    }

    #[test]
    fn rfc7296_sec3_13_1_private_selector_parse_v4_success() {
        // RFC 7296, Section 3.13.1: Test private Selector::parse with valid 16-octet IPv4 selector
        let sub = [
            TS_IPV4_ADDR_RANGE, // TS Type: 7
            6,                  // IP Protocol ID: TCP (6)
            0x00, 0x10,         // Selector Length: 16
            0x00, 0x50,         // Start Port: 80
            0x00, 0x50,         // End Port: 80
            192, 168, 1, 1,     // Starting Address
            192, 168, 1, 254,   // Ending Address
        ];
        let selector = Selector::parse(&sub).expect("Valid 16-octet IPv4 selector MUST parse successfully");
        assert_eq!(selector.protocol, 6);
        assert_eq!(selector.start_port, 80);
        assert_eq!(selector.end_port, 80);
        assert_eq!(
            selector.range,
            Range::V4 {
                start: [192, 168, 1, 1],
                end: [192, 168, 1, 254],
            }
        );
    }

    #[test]
    fn rfc7296_sec3_13_1_private_selector_parse_v4_length_mismatch_malformed() {
        // RFC 7296, Section 3.13.1: Test private Selector::parse with TS Type 7 but length != 16
        let sub = [
            TS_IPV4_ADDR_RANGE, // TS Type: 7
            17,                 // IP Protocol ID: UDP
            0x00, 0x0C,         // Selector Length field says 12
            0x00, 0x35,         // Start Port: 53
            0x00, 0x35,         // End Port: 53
            10, 0, 0, 1,        // Only 12 octets total provided
        ];
        let err = Selector::parse(&sub).expect_err("IPv4 selector with length != 16 MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_13_1_private_selector_parse_other_ts_type() {
        // RFC 7296, Section 3.13.1: Test private Selector::parse with non-v4 TS Type (e.g. 8 for IPv6)
        let sub = [
            8,                  // TS Type: 8 (TS_IPV6_ADDR_RANGE)
            0,                  // IP Protocol ID: 0 (any)
            0x00, 0x28,         // Selector Length: 40
            0x00, 0x00,         // Start Port: 0
            0xFF, 0xFF,         // End Port: 65535
        ];
        let selector = Selector::parse(&sub).expect("Non-v4 TS Type MUST parse as Range::Other");
        assert_eq!(selector.protocol, 0);
        assert_eq!(selector.start_port, 0);
        assert_eq!(selector.end_port, 65535);
        assert_eq!(selector.range, Range::Other(8));
    }

    #[test]
    fn rfc7296_sec3_13_private_selectors_take_short_rest_malformed() {
        // RFC 7296, Section 3.13.1: Test private Selectors::take when rest.len() < HEAD_LEN (8)
        let body = [
            1, 0, 0, 0, // FIXED_LEN header: 1 selector expected
            7, 0, 0,    // Only 3 bytes in selector (less than 8 HEAD_LEN)
        ];
        let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
        let err = Selectors::take(&mut selectors).expect_err("Selector shorter than HEAD_LEN MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_13_private_selectors_take_invalid_len_malformed() {
        // RFC 7296, Section 3.13.1: Test private Selectors::take when length < HEAD_LEN or > rest.len()
        let body = [
            1, 0, 0, 0, // FIXED_LEN header: 1 selector
            7, 0, 0, 4, // Selector Length field = 4 (< HEAD_LEN 8)
            0, 0, 0, 0,
        ];
        let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
        let err = Selectors::take(&mut selectors).expect_err("Selector Length < 8 MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_13_private_selectors_take_count_mismatch_malformed() {
        // RFC 7296, Section 3.13: Test private Selectors::take when left == 0 but tail is not empty
        let body = [
            1, 0, 0, 0, // Header claims 1 selector
            // Selector 1 (16 bytes)
            7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1, 10, 0, 0, 2,
            // Extra trailing selector (16 bytes)
            7, 0, 0, 16, 0, 0, 0xFF, 0xFF, 10, 0, 0, 3, 10, 0, 0, 4,
        ];
        let mut selectors = Selectors::parse(&body).expect("Initial Selectors construction succeeds");
        let err = Selectors::take(&mut selectors).expect_err("Trailing data after expected count MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }
}