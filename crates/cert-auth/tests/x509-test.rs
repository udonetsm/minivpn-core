use cert_auth::{verify_chain, Error, Host, SigAlg, Verifier};
use std::vec::Vec;

struct DummyVerifier {
    valid: bool,
}

impl Verifier for DummyVerifier {
    fn verify(&self, _alg: SigAlg, _spki: &[u8], _message: &[&[u8]], _signature: &[u8]) -> bool {
        self.valid
    }
}

// Helper function to encode DER Tag-Length-Value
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

fn make_test_cert(
    subject_cn: &str,
    issuer_cn: &str,
    not_before_utc: &[u8],
    not_after_utc: &[u8],
    dns_san: Option<&str>,
    basic_constraints: Option<(bool, Option<u8>)>,
    key_usage_cert_sign: bool,
    unknown_critical_ext: bool,
    corrupt_sig_alg: bool,
) -> Vec<u8> {
    let sig_alg_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]; // rsaWithSHA256
    let sig_alg = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_oid));
    let serial = enc_tlv(0x02, &[0x01]);

    let issuer = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, issuer_cn.as_bytes()).as_slice()].concat(),
            ),
        ),
    );
    let subject = enc_tlv(
        0x30,
        &enc_tlv(
            0x31,
            &enc_tlv(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, subject_cn.as_bytes()).as_slice()].concat(),
            ),
        ),
    );
    let validity = enc_tlv(
        0x30,
        &[enc_tlv(0x17, not_before_utc), enc_tlv(0x17, not_after_utc)].concat(),
    );
    let spki = enc_tlv(
        0x30,
        &[sig_alg.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02, 0x03])].concat(),
    );

    let mut extensions_vec = Vec::new();

    if let Some(dns) = dns_san {
        let san_val = enc_tlv(0x30, &enc_tlv(0x82, dns.as_bytes()));
        let ext_san = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, &san_val)].concat(),
        );
        extensions_vec.extend_from_slice(&ext_san);
    }

    if let Some((ca, path_len)) = basic_constraints {
        let mut bc_parts = Vec::new();
        if ca {
            bc_parts.extend_from_slice(&enc_tlv(0x01, &[0xff]));
        } else {
            bc_parts.extend_from_slice(&enc_tlv(0x01, &[0x00]));
        }
        if let Some(pl) = path_len {
            bc_parts.extend_from_slice(&enc_tlv(0x02, &[pl]));
        }
        let bc_val = enc_tlv(0x30, &bc_parts);
        let ext_bc = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x13]), enc_tlv(0x04, &bc_val)].concat(),
        );
        extensions_vec.extend_from_slice(&ext_bc);
    }

    {
        // KeyUsage BIT STRING: if key_usage_cert_sign is true, bit 5 (keyCertSign) set; if false, bit 5 unset
        let bits = if key_usage_cert_sign { &[0x02, 0x04] } else { &[0x02, 0x80] };
        let ku_val = enc_tlv(0x03, bits);
        let ext_ku = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x0f]), enc_tlv(0x04, &ku_val)].concat(),
        );
        extensions_vec.extend_from_slice(&ext_ku);
    }

    if unknown_critical_ext {
        // Unknown OID 2.5.29.99 with critical = TRUE (BOOLEAN 0xFF)
        let ext_unknown = enc_tlv(
            0x30,
            &[
                enc_tlv(0x06, &[0x55, 0x1d, 0x63]),
                enc_tlv(0x01, &[0xff]),
                enc_tlv(0x04, &[0x01, 0x02]),
            ]
            .concat(),
        );
        extensions_vec.extend_from_slice(&ext_unknown);
    }

    let version_v3 = enc_tlv(0xa0, &enc_tlv(0x02, &[0x02]));
    let ext_container = enc_tlv(0xa3, &enc_tlv(0x30, &extensions_vec));

    let tbs_sig_alg = if corrupt_sig_alg {
        enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05])) // sha1WithRSA
    } else {
        sig_alg.clone()
    };

    let tbs = enc_tlv(
        0x30,
        &[
            version_v3,
            serial,
            tbs_sig_alg,
            issuer,
            validity,
            subject,
            spki,
            ext_container,
        ]
        .concat(),
    );

    let signature = enc_tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc]);
    enc_tlv(0x30, &[tbs, sig_alg, signature].concat())
}

#[test]
fn rfc5280_sec6_1_verify_chain_x509_valid_v3_cert_positive() {
    // RFC 5280, Section 6.1: Valid certificate path validation with pinned leaf cert
    let cert_der = make_test_cert(
        "server.example.com",
        "CA",
        b"200101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        false,
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(&[&cert_der], &[&cert_der], 1600000000, host, &verifier);
    assert!(result.is_ok());
}

#[test]
fn rfc5280_sec6_1_3_verify_chain_x509_expired_cert_negative() {
    // RFC 5280, Section 6.1.3: Certificate validity check fails if current time > notAfter
    let cert_der = make_test_cert(
        "server.example.com",
        "CA",
        b"200101000000Z",
        b"201231235959Z",
        Some("server.example.com"),
        None,
        false,
        false,
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    // Time set to year 2022
    let result = verify_chain(&[&cert_der], &[&cert_der], 1650000000, host, &verifier);
    assert_eq!(result, Err(Error::Expired));
}

#[test]
fn rfc5280_sec6_1_3_verify_chain_x509_not_yet_valid_cert_negative() {
    // RFC 5280, Section 6.1.3: Certificate validity check fails if current time < notBefore
    let cert_der = make_test_cert(
        "server.example.com",
        "CA",
        b"250101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        false,
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    // Time set to year 2020
    let result = verify_chain(&[&cert_der], &[&cert_der], 1600000000, host, &verifier);
    assert_eq!(result, Err(Error::NotYetValid));
}

#[test]
fn rfc5280_sec4_2_verify_chain_x509_unsupported_critical_ext_negative() {
    // RFC 5280, Section 4.2: Reject certificate with unrecognized critical extension
    let cert_der = make_test_cert(
        "server.example.com",
        "CA",
        b"200101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        true, // unknown_critical_ext
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(&[&cert_der], &[&cert_der], 1600000000, host, &verifier);
    assert_eq!(result, Err(Error::UnsupportedCritical));
}

#[test]
fn rfc5280_sec6_1_4_verify_chain_x509_non_ca_intermediate_negative() {
    // RFC 5280, Section 6.1.4: Intermediate certificate MUST have cA = TRUE in BasicConstraints
    let leaf_der = make_test_cert(
        "server.example.com",
        "Intermediate",
        b"200101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        false,
        false,
    );
    let inter_der = make_test_cert(
        "Intermediate",
        "Root CA",
        b"200101000000Z",
        b"300101000000Z",
        None,
        Some((false, None)), // cA = false
        true,
        false,
        false,
    );
    let root_der = make_test_cert(
        "Root CA",
        "Root CA",
        b"200101000000Z",
        b"300101000000Z",
        None,
        Some((true, None)),
        true,
        false,
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(
        &[&leaf_der, &inter_der],
        &[&root_der],
        1600000000,
        host,
        &verifier,
    );
    assert_eq!(result, Err(Error::NotCa));
}

#[test]
fn rfc5280_sec6_1_4_verify_chain_x509_key_usage_no_cert_sign_negative() {
    // RFC 5280, Section 6.1.4(n): Intermediate certificate without keyCertSign in KeyUsage
    let leaf_der = make_test_cert(
        "server.example.com",
        "Intermediate",
        b"200101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        false,
        false,
    );
    // KeyUsage present but keyCertSign is false
    let inter_der = make_test_cert(
        "Intermediate",
        "Root CA",
        b"200101000000Z",
        b"300101000000Z",
        None,
        Some((true, None)),
        false, // key_usage_cert_sign = false
        false,
        false,
    );
    let root_der = make_test_cert(
        "Root CA",
        "Root CA",
        b"200101000000Z",
        b"300101000000Z",
        None,
        Some((true, None)),
        true,
        false,
        false,
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(
        &[&leaf_der, &inter_der],
        &[&root_der],
        1600000000,
        host,
        &verifier,
    );
    assert_eq!(result, Err(Error::NotCa));
}

#[test]
fn rfc5280_sec4_1_verify_chain_x509_malformed_der_negative() {
    // RFC 5280, Section 4.1: Malformed DER input returns Error::Malformed
    let invalid_der = [0x30, 0x05, 0x01, 0x02];
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(&[&invalid_der], &[&invalid_der], 1600000000, host, &verifier);
    assert_eq!(result, Err(Error::Malformed));
}

#[test]
fn rfc5280_sec4_1_1_2_verify_chain_x509_sig_alg_mismatch_negative() {
    // RFC 5280, Section 4.1.1.2: Mismatch between outer signatureAlgorithm and TBS signature
    let cert_der = make_test_cert(
        "server.example.com",
        "CA",
        b"200101000000Z",
        b"300101000000Z",
        Some("server.example.com"),
        None,
        false,
        false,
        true, // corrupt_sig_alg
    );
    let verifier = DummyVerifier { valid: true };
    let host = Host::Dns(b"server.example.com");
    let result = verify_chain(&[&cert_der], &[&cert_der], 1600000000, host, &verifier);
    assert_eq!(result, Err(Error::Malformed));
}