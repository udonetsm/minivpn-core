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


#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    // RFC 5280, Section 4.2.1.6: Subject Alternative Name
    // "dNSName [2] IA5String (implicit tag 0x82)"
    #[test]
    fn rfc5280_sec4_2_1_6_dns_name_tag_constant() {
        assert_eq!(DNS_NAME, 0x82);
    }

    // RFC 5280, Section 4.2.1.6: Subject Alternative Name
    // "iPAddress [7] OCTET STRING (implicit tag 0x87)"
    #[test]
    fn rfc5280_sec4_2_1_6_ip_address_tag_constant() {
        assert_eq!(IP_ADDRESS, 0x87);
    }

    // RFC 6125, Section 6.4.1: Checking of Traditional Domain Names (Positive)
    // "matching of the reference identifier against the presented identifier is performed by comparing the set of domain name labels"
    #[test]
    fn rfc6125_sec6_4_1_dns_matches_exact_match_positive() {
        assert!(dns_matches(b"example.com", b"example.com"));
    }

    // RFC 6125, Section 6.4.1: Checking of Traditional Domain Names Case-Insensitive (Positive)
    // "comparing the set of domain name labels using a case-insensitive ASCII comparison"
    #[test]
    fn rfc6125_sec6_4_1_dns_matches_case_insensitive_positive() {
        assert!(dns_matches(b"EXAMPLE.COM", b"example.com"));
        assert!(dns_matches(b"Example.Com", b"EXAMPLE.COM"));
    }

    // RFC 6125, Section 6.4.1: Checking of Traditional Domain Names Mismatch (Negative)
    // "Each label MUST match in order for the names to be considered to match"
    #[test]
    fn rfc6125_sec6_4_1_dns_matches_mismatch_negative() {
        assert!(!dns_matches(b"example.com", b"other.com"));
        assert!(!dns_matches(b"sub.example.com", b"example.com"));
    }

    // RFC 6125, Section 6.4.3: Checking of Wildcard Certificates Leftmost Label (Positive)
    // "If the wildcard character is the only character of the left-most label... compare against the left-most label"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_single_label_positive() {
        assert!(dns_matches(b"*.example.com", b"foo.example.com"));
        assert!(dns_matches(b"*.EXAMPLE.COM", b"FOO.example.com"));
    }

    // RFC 6125, Section 6.4.3: Checking of Wildcard Certificates Multiple Labels (Negative)
    // "the client SHOULD NOT compare against anything but the left-most label of the reference identifier (e.g., *.example.com would match foo.example.com but not bar.foo.example.com)"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_multiple_labels_negative() {
        assert!(!dns_matches(b"*.example.com", b"bar.foo.example.com"));
    }

    // RFC 6125, Section 6.4.3: Checking of Wildcard Certificates Bare Domain (Negative)
    // "*.example.com would match foo.example.com but not example.com"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_bare_domain_negative() {
        assert!(!dns_matches(b"*.example.com", b"example.com"));
    }

    // RFC 6125, Section 6.4.3: Checking of Wildcard Certificates Non-Leftmost Label (Negative)
    // "The client SHOULD NOT attempt to match a presented identifier in which the wildcard character comprises a label other than the left-most label"
    #[test]
    fn rfc6125_sec6_4_3_dns_matches_wildcard_non_leftmost_negative() {
        assert!(!dns_matches(b"foo.*.example.com", b"foo.bar.example.com"));
    }
}