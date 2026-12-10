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
    for selector in Selectors::doit(body)? {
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
    for selector in Selectors::doit(body)? {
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
    for selector in Selectors::doit(body)? {
        if let Range::V4 { start, end } = selector?.range {
            if u32::from_be_bytes(start) <= a && a <= u32::from_be_bytes(end) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
