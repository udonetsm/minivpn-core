use cert_auth::Error;

#[path = "../src/der.rs"]
mod der;
#[path = "../src/x509.rs"]
mod x509;
#[path = "../src/name.rs"]
mod name;

use name::{matches, Host};
use x509::Cert;

fn parse_cert(der: &[u8]) -> Cert<'_> {
    let cert = Cert::parse(der).expect("Valid certificate parsing should succeed");
    let _ = (cert.tbs, cert.sig_alg, cert.issuer, cert.subject, cert.spki);
    cert
}

// Helper to encode DER Tag-Length-Value octets
fn enc_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    if val.len() < 128 {
        out.push(val.len() as u8);
    } else if val.len() <= 255 {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

// Helper to construct a valid X.509 v3 DER certificate with specified subjectAltName entries
fn make_test_cert_with_san(san_entries: &[(u8, &[u8])]) -> Vec<u8> {
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]; // sha256WithRSAEncryption
    let sig_alg_tbs_tlv = enc_tlv(0x30, &enc_tlv(0x06, rsa_oid));
    let sig_alg_outer_tlv = enc_tlv(0x30, &enc_tlv(0x06, rsa_oid));
    let serial = enc_tlv(0x02, &[0x01]);
    let issuer = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x04, 0x03],
                    enc_tlv(0x0c, b"Issuer CA").as_slice(),
                ]
                .concat(),
            ),
        ),
    );
    let subject = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x04, 0x03],
                    enc_tlv(0x0c, b"Test Subject").as_slice(),
                ]
                .concat(),
            ),
        ),
    );
    let validity = enc_tlv(
        0x30,
        &[enc_tlv(0x17, b"200101000000Z"), enc_tlv(0x17, b"300101000000Z")].concat(),
    );
    let spki = enc_tlv(
        0x30,
        &[sig_alg_tbs_tlv.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02])].concat(),
    );

    let mut extensions = Vec::new();
    if !san_entries.is_empty() {
        let mut san_seq_bytes = Vec::new();
        for &(tag, val) in san_entries {
            san_seq_bytes.extend_from_slice(&enc_tlv(tag, val));
        }
        let san_val = enc_tlv(0x30, &san_seq_bytes);
        let ext_san = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, &san_val)].concat(),
        );
        extensions.extend_from_slice(&ext_san);
    }

    let mut tbs_parts = Vec::new();
    tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02]))); // v3
    tbs_parts.extend_from_slice(&serial);
    tbs_parts.extend_from_slice(&sig_alg_tbs_tlv);
    tbs_parts.extend_from_slice(&issuer);
    tbs_parts.extend_from_slice(&validity);
    tbs_parts.extend_from_slice(&subject);
    tbs_parts.extend_from_slice(&spki);

    if !extensions.is_empty() {
        tbs_parts.extend_from_slice(&enc_tlv(0xa3, &enc_tlv(0x30, &extensions)));
    }

    let tbs = enc_tlv(0x30, &tbs_parts);
    let sig = enc_tlv(0x03, &[0x00, 0x01, 0x02]);
    enc_tlv(0x30, &[tbs, sig_alg_outer_tlv, sig].concat())
}

// Helper to construct a test cert with a raw malformed subjectAltName payload
fn make_test_cert_with_raw_san_ext(raw_san_payload: &[u8]) -> Vec<u8> {
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let sig_alg_tbs_tlv = enc_tlv(0x30, &enc_tlv(0x06, rsa_oid));
    let sig_alg_outer_tlv = enc_tlv(0x30, &enc_tlv(0x06, rsa_oid));
    let serial = enc_tlv(0x02, &[0x01]);
    let issuer = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x04, 0x03],
                    enc_tlv(0x0c, b"Issuer CA").as_slice(),
                ]
                .concat(),
            ),
        ),
    );
    let subject = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x04, 0x03],
                    enc_tlv(0x0c, b"Test Subject").as_slice(),
                ]
                .concat(),
            ),
        ),
    );
    let validity = enc_tlv(
        0x30,
        &[enc_tlv(0x17, b"200101000000Z"), enc_tlv(0x17, b"300101000000Z")].concat(),
    );
    let spki = enc_tlv(
        0x30,
        &[sig_alg_tbs_tlv.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02])].concat(),
    );

    let ext_san = enc_tlv(
        0x30,
        &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, raw_san_payload)].concat(),
    );

    let mut tbs_parts = Vec::new();
    tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])));
    tbs_parts.extend_from_slice(&serial);
    tbs_parts.extend_from_slice(&sig_alg_tbs_tlv);
    tbs_parts.extend_from_slice(&issuer);
    tbs_parts.extend_from_slice(&validity);
    tbs_parts.extend_from_slice(&subject);
    tbs_parts.extend_from_slice(&spki);
    tbs_parts.extend_from_slice(&enc_tlv(0xa3, &enc_tlv(0x30, &ext_san)));

    let tbs = enc_tlv(0x30, &tbs_parts);
    let sig = enc_tlv(0x03, &[0x00, 0x01, 0x02]);
    enc_tlv(0x30, &[tbs, sig_alg_outer_tlv, sig].concat())
}

// RFC 6125, Section 6.4.1: Matching of Traditional Domain Names (Positive)
// "matching of the reference identifier against the presented identifier is performed by comparing the set of domain name labels"
#[test]
fn rfc6125_sec6_4_1_dns_name_match_positive() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"sub.example.com")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"sub.example.com")), Ok(true));
}

// RFC 6125, Section 6.4.1: Case-Insensitive Matching of Domain Names (Positive)
// "comparing the set of domain name labels using a case-insensitive ASCII comparison"
#[test]
fn rfc6125_sec6_4_1_dns_name_case_insensitive_match_positive() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"VPN.Example.COM")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"vpn.example.com")), Ok(true));
}

// RFC 6125, Section 6.4.1: Domain Name Mismatch (Negative)
// "Each label MUST match in order for the names to be considered to match"
#[test]
fn rfc6125_sec6_4_1_dns_name_mismatch_negative() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"example.com")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"other.com")), Ok(false));
}

// RFC 6125, Section 6.4.3: Wildcard Matching Left-Most Label (Positive)
// "If the wildcard character is the only character of the left-most label in the presented identifier, the client SHOULD NOT compare against anything but the left-most label"
#[test]
fn rfc6125_sec6_4_3_wildcard_dns_leftmost_label_positive() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"*.example.com")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"vpn.example.com")), Ok(true));
    assert_eq!(matches(&cert, Host::Dns(b"FOO.EXAMPLE.COM")), Ok(true));
}

// RFC 6125, Section 6.4.3: Wildcard Matching Across Multiple Labels (Negative)
// "*.example.com would match foo.example.com but not bar.foo.example.com"
#[test]
fn rfc6125_sec6_4_3_wildcard_dns_multiple_labels_negative() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"*.example.com")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"a.b.example.com")), Ok(false));
}

// RFC 6125, Section 6.4.3: Wildcard Matching Bare Domain (Negative)
// "*.example.com would match foo.example.com but not example.com"
#[test]
fn rfc6125_sec6_4_3_wildcard_dns_bare_domain_negative() {
    let cert_der = make_test_cert_with_san(&[(0x82, b"*.example.com")]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"example.com")), Ok(false));
}

// RFC 5280, Section 4.2.1.6: IPv4 Address SAN Matching (Positive)
// "For IP version 4... the octet string MUST contain exactly four octets."
#[test]
fn rfc5280_sec4_2_1_6_ipv4_address_match_positive() {
    let cert_der = make_test_cert_with_san(&[(0x87, &[192, 168, 1, 1])]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Ip(&[192, 168, 1, 1])), Ok(true));
}

// RFC 5280, Section 4.2.1.6: IPv4 Address SAN Mismatch (Negative)
// "iPAddress [7] OCTET STRING mismatch"
#[test]
fn rfc5280_sec4_2_1_6_ipv4_address_mismatch_negative() {
    let cert_der = make_test_cert_with_san(&[(0x87, &[192, 168, 1, 1])]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Ip(&[192, 168, 1, 2])), Ok(false));
}

// RFC 5280, Section 4.2.1.6: IPv6 Address SAN Matching (Positive)
// "For IP version 6... the octet string MUST contain exactly sixteen octets."
#[test]
fn rfc5280_sec4_2_1_6_ipv6_address_match_positive() {
    let ip6 = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let cert_der = make_test_cert_with_san(&[(0x87, &ip6)]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Ip(&ip6)), Ok(true));
}

// RFC 5280, Section 4.2.1.6: IPv6 Address SAN Mismatch (Negative)
// "IPv6 address octet string mismatch"
#[test]
fn rfc5280_sec4_2_1_6_ipv6_address_mismatch_negative() {
    let ip6_cert = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let ip6_host = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    ];
    let cert_der = make_test_cert_with_san(&[(0x87, &ip6_cert)]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Ip(&ip6_host)), Ok(false));
}

// RFC 5280, Section 4.2.1.6: Multiple SAN Entries Iteration (Positive)
// "Multiple name forms, and multiple instances of each name form, MAY be included."
#[test]
fn rfc5280_sec4_2_1_6_multiple_san_entries_positive() {
    let cert_der = make_test_cert_with_san(&[
        (0x82, b"first.com"),
        (0x82, b"second.com"),
        (0x87, &[10, 0, 0, 1]),
    ]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"second.com")), Ok(true));
    assert_eq!(matches(&cert, Host::Ip(&[10, 0, 0, 1])), Ok(true));
}

// RFC 5280, Section 4.2.1.6: Absent subjectAltName Returns False (Negative)
// "If subjectAltName extension is absent, matches returns false"
#[test]
fn rfc5280_sec4_2_1_6_san_absent_negative() {
    let cert_der = make_test_cert_with_san(&[]);
    let cert = parse_cert(&cert_der);
    assert_eq!(matches(&cert, Host::Dns(b"example.com")), Ok(false));
}

// RFC 5280, Section 4.2.1.6: Host Type Mismatch Against SAN Entries (Negative)
// "dNSName tag [2] does not match Host::Ip and iPAddress tag [7] does not match Host::Dns"
#[test]
fn rfc5280_sec4_2_1_6_san_type_mismatch_negative() {
    let cert_der_dns = make_test_cert_with_san(&[(0x82, b"10.0.0.1")]);
    let cert_dns = Cert::parse(&cert_der_dns).expect("Valid certificate parsing should succeed");
    assert_eq!(matches(&cert_dns, Host::Ip(&[10, 0, 0, 1])), Ok(false));

    let cert_der_ip = make_test_cert_with_san(&[(0x87, &[192, 168, 1, 1])]);
    let cert_ip = Cert::parse(&cert_der_ip).expect("Valid certificate parsing should succeed");
    assert_eq!(matches(&cert_ip, Host::Dns(b"192.168.1.1")), Ok(false));
}

// RFC 5280, Section 4.2.1.6: Malformed SubjectAltName Extension (Negative)
// "Non-SEQUENCE subjectAltName payload must return Error::Malformed"
#[test]
fn rfc5280_sec4_2_1_6_malformed_san_extension_negative() {
    let cert_der = make_test_cert_with_raw_san_ext(&[0x04, 0x02, 0x00, 0x00]);
    let cert = Cert::parse(&cert_der).expect("Valid outer certificate structure");
    assert_eq!(matches(&cert, Host::Dns(b"example.com")), Err(Error::Malformed));
}