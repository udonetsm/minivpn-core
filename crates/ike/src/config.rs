//! Configuration payload values, RFC 7296, sections 2.19 and 3.15.

use ike_wire::cp::{self, Attribute, Cp};

use crate::Error;

/// Most DNS servers kept from a reply.
pub const MAX_DNS: usize = 4;

/// What the responder assigned (RFC 7296, section 3.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// INTERNAL_IP4_ADDRESS.
    pub address: [u8; 4],
    /// INTERNAL_IP4_DNS, the first `dns_len` entries.
    pub dns: [[u8; 4]; MAX_DNS],
    pub dns_len: usize,
}

/// Writes a CFG_REQUEST asking for an address and DNS servers into `out` and
/// returns its size (RFC 7296, section 2.19).
pub fn request(out: &mut [u8]) -> Result<usize, Error> {
    let attributes = [
        Attribute {
            kind: cp::INTERNAL_IP4_ADDRESS,
            value: &[],
        },
        Attribute {
            kind: cp::INTERNAL_IP4_DNS,
            value: &[],
        },
    ];
    Ok(cp::write(cp::CFG_REQUEST, &attributes, out)?)
}

/// Reads a CFG_REPLY (RFC 7296, section 3.15). Unknown attributes are
/// ignored; more DNS servers than `MAX_DNS` are dropped. A reply without an
/// address is `Missing`.
pub fn lease(body: &[u8]) -> Result<Lease, Error> {
    let reply = Cp::doit(body)?;
    if reply.kind != cp::CFG_REPLY {
        return Err(Error::NotReply);
    }
    let mut lease = Lease {
        address: [0; 4],
        dns: [[0; 4]; MAX_DNS],
        dns_len: 0,
    };
    let mut have_address = false;
    for attribute in reply.attributes {
        let attribute = attribute?;
        let value: Option<[u8; 4]> = match attribute.kind {
            cp::INTERNAL_IP4_ADDRESS | cp::INTERNAL_IP4_DNS => {
                Some(attribute.value.try_into().map_err(|_| Error::Attribute)?)
            }
            _ => None,
        };
        match (attribute.kind, value) {
            (cp::INTERNAL_IP4_ADDRESS, Some(v)) => {
                lease.address = v;
                have_address = true;
            }
            (cp::INTERNAL_IP4_DNS, Some(v)) if lease.dns_len < MAX_DNS => {
                lease.dns[lease.dns_len] = v;
                lease.dns_len += 1;
            }
            _ => {}
        }
    }
    if have_address {
        Ok(lease)
    } else {
        Err(Error::Missing)
    }
}
