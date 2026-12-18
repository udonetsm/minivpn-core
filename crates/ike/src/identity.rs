//! The identity sent in IDi, RFC 7296, section 3.5.

use ike_wire::id::{Id, ID_FQDN, ID_IPV4_ADDR, ID_RFC822_ADDR};

use crate::Error;

/// How a configured identity string is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity<'a> {
    /// A dotted IPv4 address, sent as 4 octets (RFC 7296, section 3.5).
    Ipv4([u8; 4]),
    /// A name with `@`, sent as ID_RFC822_ADDR.
    Rfc822(&'a [u8]),
    /// Any other name, sent as ID_FQDN.
    Fqdn(&'a [u8]),
}

impl<'a> Identity<'a> {
    /// Sorts the identity text: dotted decimal IPv4, else RFC 822 if it has
    /// an `@`, else FQDN (RFC 7296, section 3.5).
    pub fn parse(text: &'a [u8]) -> Self {
        if let Some(address) = dotted(text) {
            Identity::Ipv4(address)
        } else if text.contains(&b'@') {
            Identity::Rfc822(text)
        } else {
            Identity::Fqdn(text)
        }
    }

    /// Writes the IDi body into `out` and returns its size. The caller keeps
    /// the written body for AUTH (RFC 7296, section 2.15).
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let id = match self {
            Identity::Ipv4(a) => Id {
                kind: ID_IPV4_ADDR,
                data: a,
            },
            Identity::Rfc822(n) => Id {
                kind: ID_RFC822_ADDR,
                data: n,
            },
            Identity::Fqdn(n) => Id {
                kind: ID_FQDN,
                data: n,
            },
        };
        Ok(id.write(out)?)
    }
}

/// `a.b.c.d` with decimal parts up to 255.
fn dotted(text: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split(|&b| b == b'.');
    for octet in &mut out {
        let part = parts.next().filter(|p| (1..=3).contains(&p.len()))?;
        let mut n = 0u16;
        for &b in part {
            if !b.is_ascii_digit() {
                return None;
            }
            n = n * 10 + u16::from(b - b'0');
        }
        *octet = u8::try_from(n).ok()?;
    }
    parts.next().is_none().then_some(out)
}
