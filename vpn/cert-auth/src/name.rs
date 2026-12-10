//! Server name check, RFC 6125, section 6.4, applied to the subjectAltName
//! of RFC 5280, section 4.2.1.6. The Common Name is not used.

use crate::x509::Cert;
use crate::Error;

/// dNSName [2] IA5String (RFC 5280, section 4.2.1.6).
const DNS_NAME: u8 = 0x82;
/// iPAddress [7] OCTET STRING (RFC 5280, section 4.2.1.6).
const IP_ADDRESS: u8 = 0x87;

/// The name the client connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    /// A DNS name, ASCII.
    Dns(&'a [u8]),
    /// An address, 4 or 16 octets.
    Ip(&'a [u8]),
}

/// True if `cert` names `host` (RFC 6125, sections 6.4.1 and 6.4.3).
pub fn matches(cert: &Cert, host: Host) -> Result<bool, Error> {
    let Some(mut names) = cert.alt_names()? else {
        return Ok(false);
    };
    while !names.is_empty() {
        let name = names.any()?;
        let hit = match (name.tag, host) {
            (DNS_NAME, Host::Dns(h)) => dns_matches(name.value, h),
            (IP_ADDRESS, Host::Ip(a)) => name.value == a,
            _ => false,
        };
        if hit {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Case-insensitive; `*.` as the left-most label matches exactly one label
/// (RFC 6125, section 6.4.3).
fn dns_matches(pattern: &[u8], host: &[u8]) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    match (
        pattern.strip_prefix(b"*"),
        host.iter().position(|&b| b == b'.'),
    ) {
        (Some(tail), Some(dot)) if dot > 0 && tail.first() == Some(&b'.') => {
            host[dot..].eq_ignore_ascii_case(tail)
        }
        _ => false,
    }
}
