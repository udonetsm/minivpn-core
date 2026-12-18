use cert_auth::{verify_chain, Error, Host, Leaf, SigAlg, Verifier};

struct DummyVerifier {
    valid: bool,
}

impl Verifier for DummyVerifier {
    fn verify(&self, _alg: SigAlg, _spki: &[u8], _message: &[&[u8]], _signature: &[u8]) -> bool {
        self.valid
    }
}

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

    if key_usage_cert_sign {
        let ku_val = enc_tlv(0x03, &[0x00, 0x04]);
        let ext_ku = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x0f]), enc_tlv(0x04, &ku_val)].concat(),
        );
        extensions_vec.extend_from_slice(&ext_ku);
    }

    let mut tbs_parts = Vec::new();
    tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])));
    tbs_parts.extend_from_slice(&serial);
    tbs_parts.extend_from_slice(&sig_alg);
    tbs_parts.extend_from_slice(&issuer);
    tbs_parts.extend_from_slice(&validity);
    tbs_parts.extend_from_slice(&subject);
    tbs_parts.extend_from_slice(&spki);

    if !extensions_vec.is_empty() {
        let exts_seq = enc_tlv(0x30, &extensions_vec);
        tbs_parts.extend_from_slice(&enc_tlv(0xa3, &exts_seq));
    }

    let tbs = enc_tlv(0x30, &tbs_parts);
    let signature_value = enc_tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc]);
    enc_tlv(0x30, &[tbs, sig_alg, signature_value].concat())
}

// RFC 7296, Section 3.6: CERT Payload Sequence Validation
// "If the certificate sequence is empty, verification must return Error::Empty"
#[test]
fn rfc7296_sec3_6_verify_chain_empty_negative() {
    let verifier = DummyVerifier { valid: true };
    let res = verify_chain(&[], &[], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Empty));
}

// RFC 5280, Section 6.1: Certification Path Validation Length Limit
// "Chain exceeding MAX_CHAIN certificates must return Error::TooMany"
#[test]
fn rfc5280_sec6_1_verify_chain_too_many_negative() {
    let verifier = DummyVerifier { valid: true };
    let dummy_cert = [0u8; 10];
    let chain = vec![dummy_cert.as_slice(); 17];
    let res = verify_chain(&chain, &[], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::TooMany));
}

// RFC 5280, Section 6.1: End-Entity Certificate Syntax Validation
// "Malformed leaf certificate must return Error::Malformed"
#[test]
fn rfc5280_sec6_1_verify_chain_malformed_leaf_negative() {
    let verifier = DummyVerifier { valid: true };
    let malformed_leaf = b"not_a_valid_der_cert";
    let res = verify_chain(&[malformed_leaf.as_slice()], &[], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Malformed));
}

// RFC 5280, Section 6.1.3: Certificate Validity Time Check (Expired)
// "Current time after notAfter must return Error::Expired"
#[test]
fn rfc5280_sec6_1_3_verify_chain_expired_leaf_negative() {
    let verifier = DummyVerifier { valid: true };
    let leaf_cert = make_test_cert("Server", "Root CA", b"000101000000Z", b"100101000000Z", Some("example.com"), None, false);
    // Timestamp 1577836800 is 2020-01-01 (after 2010-01-01)
    let res = verify_chain(&[leaf_cert.as_slice()], &[leaf_cert.as_slice()], 1577836800, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Expired));
}

// RFC 5280, Section 6.1.3: Certificate Validity Time Check (Not Yet Valid)
// "Current time before notBefore must return Error::NotYetValid"
#[test]
fn rfc5280_sec6_1_3_verify_chain_not_yet_valid_leaf_negative() {
    let verifier = DummyVerifier { valid: true };
    let leaf_cert = make_test_cert("Server", "Root CA", b"300101000000Z", b"400101000000Z", Some("example.com"), None, false);
    // Timestamp 1577836800 is 2020-01-01 (before 2030-01-01)
    let res = verify_chain(&[leaf_cert.as_slice()], &[leaf_cert.as_slice()], 1577836800, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::NotYetValid));
}

// RFC 6125, Section 6.4: Server Identity Verification (Name Mismatch)
// "Host name mismatch must return Error::NameMismatch"
#[test]
fn rfc6125_sec6_4_verify_chain_name_mismatch_negative() {
    let verifier = DummyVerifier { valid: true };
    let leaf_cert = make_test_cert("Server", "Root CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);
    let res = verify_chain(&[leaf_cert.as_slice()], &[leaf_cert.as_slice()], 1600000000, Host::Dns(b"mismatch.com"), &verifier);
    assert_eq!(res, Err(Error::NameMismatch));
}

// RFC 5280, Section 6.1: Pinned Leaf Certificate Verification Success
// "Leaf certificate directly present in trust anchors is accepted as pinned"
#[test]
fn rfc5280_sec6_1_verify_chain_pinned_leaf_positive() {
    let verifier = DummyVerifier { valid: true };
    let leaf_cert = make_test_cert("Server", "Root CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);
    let result = verify_chain(&[leaf_cert.as_slice()], &[leaf_cert.as_slice()], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert!(result.is_ok());
    let leaf: Leaf = result.unwrap();
    assert!(!leaf.spki.is_empty());
}

// RFC 5280, Section 6.1.3: Certificate Path Building Untrusted Issuer Failure
// "When no trust anchor matches the issuer, validation returns Error::UntrustedIssuer"
#[test]
fn rfc5280_sec6_1_3_verify_chain_untrusted_issuer_negative() {
    let verifier = DummyVerifier { valid: true };
    let leaf_cert = make_test_cert("Server", "Root CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);
    let res = verify_chain(&[leaf_cert.as_slice()], &[], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::UntrustedIssuer));
}

// RFC 5280, Section 6.1.3: Verification via Intermediate CA Success
// "Chain containing leaf and valid intermediate CA signed by trust anchor succeeds"
#[test]
fn rfc5280_sec6_1_3_verify_chain_intermediate_ca_success_positive() {
    let verifier = DummyVerifier { valid: true };
    let root_ca = make_test_cert("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let inter_ca = make_test_cert("Inter CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let leaf_cert = make_test_cert("Server", "Inter CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);

    let chain = [leaf_cert.as_slice(), inter_ca.as_slice()];
    let anchors = [root_ca.as_slice()];

    let res = verify_chain(&chain, &anchors, 1600000000, Host::Dns(b"example.com"), &verifier);
    assert!(res.is_ok());
}

// RFC 5280, Section 6.1.4: Intermediate Certificate Not CA Failure
// "Intermediate cert with cA=false in basicConstraints must return Error::NotCa"
#[test]
fn rfc5280_sec6_1_4_verify_chain_intermediate_not_ca_negative() {
    let verifier = DummyVerifier { valid: true };
    let root_ca = make_test_cert("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let inter_not_ca = make_test_cert("Inter CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((false, None)), true);
    let leaf_cert = make_test_cert("Server", "Inter CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);

    let chain = [leaf_cert.as_slice(), inter_not_ca.as_slice()];
    let anchors = [root_ca.as_slice()];

    let res = verify_chain(&chain, &anchors, 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::NotCa));
}

// RFC 5280, Section 6.1.4: Path Length Constraint Exceeded Failure
// "Intermediate cert with pathLenConstraint=0 where sub-paths exist must return Error::PathLength"
#[test]
fn rfc5280_sec6_1_4_verify_chain_path_length_exceeded_negative() {
    let verifier = DummyVerifier { valid: true };
    let root_ca = make_test_cert("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let ca1 = make_test_cert("CA 1", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, Some(0))), true);
    let ca2 = make_test_cert("CA 2", "CA 1", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let leaf_cert = make_test_cert("Server", "CA 2", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);

    let chain = [leaf_cert.as_slice(), ca2.as_slice(), ca1.as_slice()];
    let anchors = [root_ca.as_slice()];

    let res = verify_chain(&chain, &anchors, 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::PathLength));
}

// RFC 5280, Section 6.1.3: Signature Verification Failure
// "When signature verification fails, verify_chain must return Error::BadSignature"
#[test]
fn rfc5280_sec6_1_3_verify_chain_bad_signature_negative() {
    let verifier = DummyVerifier { valid: false };
    let root_ca = make_test_cert("Root CA", "Root CA", b"200101000000Z", b"300101000000Z", None, Some((true, None)), true);
    let leaf_cert = make_test_cert("Server", "Root CA", b"200101000000Z", b"300101000000Z", Some("example.com"), None, false);

    let res = verify_chain(&[leaf_cert.as_slice()], &[root_ca.as_slice()], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::BadSignature));
}