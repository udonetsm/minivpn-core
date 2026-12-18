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
    let reply = Cp::parse(body)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 3.15.1: Configuration Payload Attribute Types.
    // Lease struct MUST support Debug, Clone, Copy, PartialEq, and Eq traits.
    #[test]
    fn rfc7296_section_3_15_lease_struct_and_traits() {
        let lease1 = Lease {
            address: [192, 168, 1, 100],
            dns: [[8, 8, 8, 8], [8, 8, 4, 4], [0, 0, 0, 0], [0, 0, 0, 0]],
            dns_len: 2,
        };
        let lease2 = lease1; // Copy
        let lease3 = lease1.clone(); // Clone
        assert_eq!(lease1, lease2);
        assert_eq!(lease1, lease3);
        assert_eq!(lease1.address, [192, 168, 1, 100]);
        assert_eq!(lease1.dns_len, 2);
    }

    // RFC 7296, Section 2.19: Configuration Payloads.
    // MAX_DNS constant MUST be 4.
    #[test]
    fn rfc7296_section_2_19_config_max_dns_constant() {
        assert_eq!(MAX_DNS, 4);
    }

    // RFC 7296, Section 2.19: Requesting Configuration Attributes.
    // request() MUST build CFG_REQUEST with INTERNAL_IP4_ADDRESS and INTERNAL_IP4_DNS attributes.
    #[test]
    fn rfc7296_section_2_19_config_request_formatting() {
        let mut buf = [0u8; 64];
        let len = request(&mut buf).expect("request formatted");
        assert!(len > 0);
        // Header byte 0 is CFG_REQUEST (kind = 1)
        assert_eq!(buf[0], 1);
    }

    // RFC 7296, Section 3.15: Configuration Payload Header.
    // Invalid or non-CFG_REPLY payload MUST return Error::NotReply.
    #[test]
    fn rfc7296_section_3_15_config_lease_not_reply_error() {
        let mut buf = [0u8; 64];
        let _len = request(&mut buf).expect("request formatted");
        // Passing CFG_REQUEST payload to lease() MUST fail with Error::NotReply
        assert_eq!(lease(&buf), Err(Error::NotReply));
    }
}
