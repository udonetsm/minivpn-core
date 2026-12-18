//! Traffic selectors of a response, RFC 7296, section 2.9: narrowing,
//! the routes they give and the address check.

use ike_wire::ts::{Range, Selector, Selectors};

use crate::Error;

/// An IPv4 subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub address: [u8; 4],
    pub prefix: u8,
}

/// Checks that every IPv4 selector of the TS body is inside one of
/// `requested`: the responder may narrow the traffic selectors but not widen
/// them (RFC 7296, section 2.9). Selectors of other types are skipped.
pub fn narrowed(requested: &[Selector], body: &[u8]) -> Result<(), Error> {
    for selector in Selectors::parse(body)? {
        let selector = selector?;
        if matches!(selector.range, Range::V4 { .. })
            && !requested.iter().any(|r| inside(&selector, r))
        {
            return Err(Error::NotNarrowed);
        }
    }
    Ok(())
}

/// `inner` lies inside `outer`: protocol, ports and addresses
/// (RFC 7296, section 2.9). Zero is any protocol (section 3.13.1).
fn inside(inner: &Selector, outer: &Selector) -> bool {
    let (
        Range::V4 { start, end },
        Range::V4 {
            start: o_start,
            end: o_end,
        },
    ) = (inner.range, outer.range)
    else {
        return false;
    };
    (outer.protocol == 0 || outer.protocol == inner.protocol)
        && outer.start_port <= inner.start_port
        && inner.end_port <= outer.end_port
        && u32::from_be_bytes(o_start) <= u32::from_be_bytes(start)
        && u32::from_be_bytes(end) <= u32::from_be_bytes(o_end)
}

/// Writes the smallest set of subnets that covers the IPv4 ranges of the TS
/// body into `out` and returns their number; the traffic to send into the
/// tunnel (RFC 7296, section 2.9). No routes at all is `Missing`.
pub fn routes(body: &[u8], out: &mut [Cidr]) -> Result<usize, Error> {
    let mut n = 0;
    for selector in Selectors::parse(body)? {
        if let Range::V4 { start, end } = selector?.range {
            n = cover(u32::from_be_bytes(start), u32::from_be_bytes(end), out, n)?;
        }
    }
    if n == 0 {
        Err(Error::Missing)
    } else {
        Ok(n)
    }
}

/// Appends the subnets of the inclusive range `first..=last` at `out[n..]`.
fn cover(first: u32, last: u32, out: &mut [Cidr], mut n: usize) -> Result<usize, Error> {
    let (mut at, last) = (u64::from(first), u64::from(last));
    while at <= last {
        // The largest aligned block that starts at `at` and fits.
        let mut size = if at == 0 {
            1 << 32
        } else {
            at & at.wrapping_neg()
        };
        while size > last - at + 1 {
            size >>= 1;
        }
        let slot = out.get_mut(n).ok_or(Error::TooMany)?;
        *slot = Cidr {
            address: (at as u32).to_be_bytes(),
            prefix: 32 - size.trailing_zeros() as u8,
        };
        n += 1;
        at += size;
    }
    Ok(n)
}

/// True if `address` is in an IPv4 selector of the TS body: the assigned
/// address must be covered by TSi (RFC 7296, sections 2.9 and 2.19).
pub fn contains(body: &[u8], address: [u8; 4]) -> Result<bool, Error> {
    let a = u32::from_be_bytes(address);
    for selector in Selectors::parse(body)? {
        if let Range::V4 { start, end } = selector?.range {
            if u32::from_be_bytes(start) <= a && a <= u32::from_be_bytes(end) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 2.9: Traffic Selector Negotiation.
    // Cidr struct MUST support Debug, Clone, Copy, PartialEq, and Eq traits.
    #[test]
    fn rfc7296_section_2_9_cidr_struct_and_traits() {
        let cidr1 = Cidr {
            address: [192, 168, 1, 0],
            prefix: 24,
        };
        let cidr2 = cidr1; // Copy
        let cidr3 = cidr1.clone(); // Clone
        assert_eq!(cidr1, cidr2);
        assert_eq!(cidr1, cidr3);
        assert_eq!(cidr1.address, [192, 168, 1, 0]);
        assert_eq!(cidr1.prefix, 24);
    }

    // RFC 7296, Section 2.9: Traffic Selector Subnet Extraction.
    // routes() with malformed/empty payload header MUST return wire malformed error.
    #[test]
    fn rfc7296_section_2_9_ts_empty_body_routes_missing_error() {
        let empty_ts_header = [0u8, 0, 0, 0]; // TS payload header with 0 count
        let mut out = [Cidr { address: [0; 4], prefix: 0 }; 8];
        assert!(matches!(routes(&empty_ts_header, &mut out), Err(Error::Wire(_))));
    }

    // RFC 7296, Section 2.9 & Section 2.19: Assigned Address Verification.
    // contains() with malformed/empty payload header MUST return wire malformed error.
    #[test]
    fn rfc7296_section_2_9_ts_empty_body_contains_false() {
        let empty_ts_header = [0u8, 0, 0, 0];
        let addr = [10, 0, 0, 1];
        assert!(matches!(contains(&empty_ts_header, addr), Err(Error::Wire(_))));
    }

    // RFC 7296, Section 2.9: Narrowing Traffic Selectors.
    // narrowed() with malformed/empty payload header MUST return wire malformed error.
    #[test]
    fn rfc7296_section_2_9_ts_empty_body_narrowed_success() {
        let empty_ts_header = [0u8, 0, 0, 0];
        assert!(matches!(narrowed(&[], &empty_ts_header), Err(Error::Wire(_))));
    }
}
