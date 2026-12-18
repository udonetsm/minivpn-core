use cert_auth::{
    verify_auth, verify_chain, Error, Hash, Host, SigAlg, Signature, SignedOctets, Verifier,    HASH_ALGORITHMS,
};

struct DummyVerifier {
    result: bool,
}

impl Verifier for DummyVerifier {
    fn verify(&self, _alg: SigAlg, _spki: &[u8], _message: &[&[u8]], _signature: &[u8]) -> bool {
        self.result
    }
}

// Helper to construct DER TLV octets for test certificates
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

fn make_test_cert_der(
    version_v3: bool,
    sig_alg_oid: &[u8],
    not_before_utc: &[u8],
    not_after_utc: &[u8],
    dns_name: Option<&str>,
) -> Vec<u8> {
    let sig_alg = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_oid));
    let serial = enc_tlv(0x02, &[0x01]);
    let issuer = enc_tlv(
        0x30,
        &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"CA").as_slice()].concat())),
    );
    let validity = enc_tlv(
        0x30,
        &[enc_tlv(0x17, not_before_utc), enc_tlv(0x17, not_after_utc)].concat(),
    );
    let subject = enc_tlv(
        0x30,
        &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"Server").as_slice()].concat())),
    );
    let spki = enc_tlv(
        0x30,
        &[sig_alg.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02, 0x03])].concat(),
    );

    let mut tbs_parts = Vec::new();
    if version_v3 {
        tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])));
    }
    tbs_parts.extend_from_slice(&serial);
    tbs_parts.extend_from_slice(&sig_alg);
    tbs_parts.extend_from_slice(&issuer);
    tbs_parts.extend_from_slice(&validity);
    tbs_parts.extend_from_slice(&subject);
    tbs_parts.extend_from_slice(&spki);

    if let Some(name) = dns_name {
        let san_val = enc_tlv(0x30, &enc_tlv(0x82, name.as_bytes()));
        let ext_san = enc_tlv(
            0x30,
            &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, &san_val)].concat(),
        );
        let exts_seq = enc_tlv(0x30, &ext_san);
        tbs_parts.extend_from_slice(&enc_tlv(0xa3, &exts_seq));
    }

    let tbs = enc_tlv(0x30, &tbs_parts);
    let signature_value = enc_tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc]);
    enc_tlv(0x30, &[tbs, sig_alg, signature_value].concat())
}

// RFC 7427, Section 4: Hash Algorithm Identifiers
// "The hash algorithms offered in the SIGNATURE_HASH_ALGORITHMS notification are SHA-256, SHA-384, SHA-512"
#[test]
fn rfc7427_sec4_hash_algorithms_constant() {
    assert_eq!(HASH_ALGORITHMS, [0, 2, 0, 3, 0, 4]);
}

// RFC 7296, Section 3.8: Authentication Payload (Auth Method 1)
// "Auth Method 1: RSA Digital Signature with SHA-1"
#[test]
fn rfc7296_sec3_8_method_1_rsa_sha1_positive() {
    let raw_sig = b"rsa_signature_octets";
    let sig = Signature::parse(1, raw_sig).expect("Method 1 should parse successfully");
    assert_eq!(sig.alg, SigAlg::RsaSha1);
    assert_eq!(sig.value, raw_sig);
}

// RFC 7296, Section 3.8: Authentication Payload
// "Empty signature data with Method 1 is malformed"
#[test]
fn rfc7296_sec3_8_method_1_empty_data_negative() {
    let res = Signature::parse(1, &[]);
    assert_eq!(res, Err(Error::Malformed));
}

// RFC 7427, Section 3: Digital Signature Method 14 (RSA-SHA256)
// "Method 14: ASN.1 Length | AlgorithmIdentifier | Signature Value"
// OID 1.2.840.113549.1.1.11 = sha256WithRSAEncryption
#[test]
fn rfc7427_sec3_method_14_rsa_sha256_positive() {
    let alg_id_rsa_sha256 = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
    let sig_val = b"signature_bytes_here";

    let mut payload = Vec::new();
    payload.push(alg_id_rsa_sha256.len() as u8);
    payload.extend_from_slice(&alg_id_rsa_sha256);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).expect("Method 14 RSA-SHA256 should parse");
    assert_eq!(sig.alg, SigAlg::RsaSha256);
    assert_eq!(sig.value, sig_val);
}

// RFC 7427, Section 3: Digital Signature Method 14 (ECDSA-SHA256)
// OID 1.2.840.10045.4.3.2 = ecdsa-with-SHA256
#[test]
fn rfc7427_sec3_method_14_ecdsa_sha256_positive() {
    let alg_id_ecdsa_sha256 = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
    let sig_val = b"ecdsa_der_signature";

    let mut payload = Vec::new();
    payload.push(alg_id_ecdsa_sha256.len() as u8);
    payload.extend_from_slice(&alg_id_ecdsa_sha256);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).expect("Method 14 ECDSA-SHA256 should parse");
    assert_eq!(sig.alg, SigAlg::EcdsaSha256);
    assert_eq!(sig.value, sig_val);
}

// RFC 7427, Section 3: Digital Signature Method 14 (RSA-SHA384)
// OID 1.2.840.113549.1.1.12 = sha384WithRSAEncryption
#[test]
fn rfc7427_sec3_method_14_rsa_sha384_positive() {
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]));
    let sig_val = b"sig384";
    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::RsaSha384);
}

// RFC 7427, Section 3: Digital Signature Method 14 (RSA-SHA512)
// OID 1.2.840.113549.1.1.13 = sha512WithRSAEncryption
#[test]
fn rfc7427_sec3_method_14_rsa_sha512_positive() {
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]));
    let sig_val = b"sig512";
    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::RsaSha512);
}

// RFC 7427, Section 3: Digital Signature Method 14 (ECDSA-SHA384)
// OID 1.2.840.10045.4.3.3 = ecdsa-with-SHA384
#[test]
fn rfc7427_sec3_method_14_ecdsa_sha384_positive() {
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]));
    let sig_val = b"ecdsa384";
    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::EcdsaSha384);
}

// RFC 7427, Section 3: Digital Signature Method 14 (ECDSA-SHA512)
// OID 1.2.840.10045.4.3.4 = ecdsa-with-SHA512
#[test]
fn rfc7427_sec3_method_14_ecdsa_sha512_positive() {
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]));
    let sig_val = b"ecdsa512";
    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::EcdsaSha512);
}

// RFC 7427, Section 3: Method 14 Length Overflow / Truncation
// "If the payload is shorter than declared ASN.1 length prefix, parsing must fail"
#[test]
fn rfc7427_sec3_method_14_truncated_length_negative() {
    let payload = [10, 1, 2, 3]; // declared len 10, actual data 3
    let res = Signature::parse(14, &payload);
    assert_eq!(res, Err(Error::Malformed));
}

// RFC 7427, Section 3: Method 14 Unsupported Algorithm Identifier
// "Unknown OID should result in UnsupportedAlgorithm"
#[test]
fn rfc7427_sec3_method_14_unsupported_oid_negative() {
    let alg_id_unknown = enc_tlv(0x30, &enc_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x99]));
    let mut payload = Vec::new();
    payload.push(alg_id_unknown.len() as u8);
    payload.extend_from_slice(&alg_id_unknown);
    payload.extend_from_slice(b"sig");

    let res = Signature::parse(14, &payload);
    assert_eq!(res, Err(Error::UnsupportedAlgorithm));
}

// RFC 7427, Section 3: Method 14 Empty Data
#[test]
fn rfc7427_sec3_method_14_empty_data_negative() {
    let res = Signature::parse(14, &[]);
    assert_eq!(res, Err(Error::Malformed));
}

// RFC 7296, Section 3.8: Unsupported Authentication Method
// "Methods other than 1 and 14 return UnsupportedMethod"
#[test]
fn rfc7296_sec3_8_unsupported_method_negative() {
    assert_eq!(Signature::parse(2, &[0x00]), Err(Error::UnsupportedMethod));
    assert_eq!(Signature::parse(99, &[0x00]), Err(Error::UnsupportedMethod));
}

// RFC 7427, Section 3: SigAlg Hash Mapping
#[test]
fn rfc7427_sec3_sigalg_hash_mapping() {
    assert_eq!(SigAlg::RsaSha1.hash(), Hash::Sha1);
    assert_eq!(SigAlg::RsaSha256.hash(), Hash::Sha256);
    assert_eq!(SigAlg::EcdsaSha256.hash(), Hash::Sha256);
    assert_eq!(SigAlg::RsaSha384.hash(), Hash::Sha384);
    assert_eq!(SigAlg::EcdsaSha384.hash(), Hash::Sha384);
    assert_eq!(SigAlg::RsaSha512.hash(), Hash::Sha512);
    assert_eq!(SigAlg::EcdsaSha512.hash(), Hash::Sha512);
}

// RFC 7427, Section 3: SigAlg is_ecdsa predicate
#[test]
fn rfc7427_sec3_sigalg_is_ecdsa() {
    assert!(!SigAlg::RsaSha1.is_ecdsa());
    assert!(!SigAlg::RsaSha256.is_ecdsa());
    assert!(SigAlg::EcdsaSha256.is_ecdsa());
    assert!(SigAlg::EcdsaSha384.is_ecdsa());
    assert!(SigAlg::EcdsaSha512.is_ecdsa());
}

// RFC 5280, Section 4.1.1.2: AlgorithmIdentifier DER syntax
#[test]
fn rfc5280_sec4_1_1_2_from_algorithm_identifier_malformed() {
    assert_eq!(SigAlg::from_algorithm_identifier(&[0x04, 0x01, 0x00]), Err(Error::Malformed));
}

// RFC 7296, Section 2.15: Octets Signed by Peer
// "The signed octets are RealMessage, Nonce, and prf(SK_p, ID)"
#[test]
fn rfc7296_sec2_15_signed_octets_parts() {
    let msg = b"init_msg";
    let nonce = b"nonce_data";
    let maced_id = b"maced_id_body";
    let octets = SignedOctets {
        message: msg,
        nonce,
        maced_id,
    };
    assert_eq!(octets.parts(), [msg.as_slice(), nonce.as_slice(), maced_id.as_slice()]);
}

// RFC 7296, Section 2.15: Responder AUTH Verification Success
#[test]
fn rfc7296_sec2_15_verify_auth_success() {
    let verifier = DummyVerifier { result: true };
    let spki = b"spki_bytes";
    let sig = Signature {
        alg: SigAlg::RsaSha256,
        value: b"sig_bytes",
    };
    let octets = SignedOctets {
        message: b"msg",
        nonce: b"nonce",
        maced_id: b"id",
    };
    assert_eq!(verify_auth(&verifier, spki, &sig, &octets), Ok(()));
}

// RFC 7296, Section 2.15: Responder AUTH Verification Bad Signature Failure
#[test]
fn rfc7296_sec2_15_verify_auth_bad_signature() {
    let verifier = DummyVerifier { result: false };
    let spki = b"spki_bytes";
    let sig = Signature {
        alg: SigAlg::RsaSha256,
        value: b"sig_bytes",
    };
    let octets = SignedOctets {
        message: b"msg",
        nonce: b"nonce",
        maced_id: b"id",
    };
    assert_eq!(verify_auth(&verifier, spki, &sig, &octets), Err(Error::BadSignature));
}

// RFC 7296, Section 3.6: Verify Chain Empty Chain
#[test]
fn rfc7296_sec3_6_verify_chain_empty_chain_negative() {
    let verifier = DummyVerifier { result: true };
    let res = verify_chain(&[], &[], 100000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Empty));
}

// RFC 5280, Section 6.1: Chain Exceeding Maximum Order
#[test]
fn rfc5280_sec6_1_verify_chain_too_many_certs_negative() {
    let verifier = DummyVerifier { result: true };
    let dummy_cert = [0u8; 10];
    let chain = vec![dummy_cert.as_slice(); 17];
    let res = verify_chain(&chain, &[], 100000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::TooMany));
}

// RFC 5280, Section 6.1: Verify Chain Malformed Leaf
#[test]
fn rfc5280_sec6_1_verify_chain_malformed_leaf_negative() {
    let verifier = DummyVerifier { result: true };
    let invalid_leaf = b"not_der_cert";
    let res = verify_chain(&[invalid_leaf.as_slice()], &[], 100000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Malformed));
}

// RFC 5280, Section 6.1.3: Verify Chain Expired Leaf
#[test]
fn rfc5280_sec6_1_3_verify_chain_expired_leaf_negative() {
    let verifier = DummyVerifier { result: true };
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    // 2000-01-01 to 2010-01-01
    let cert_der = make_test_cert_der(true, rsa_oid, b"000101000000Z", b"100101000000Z", Some("example.com"));

    // Now = 2020-01-01 (timestamp ~1577836800)
    let res = verify_chain(&[cert_der.as_slice()], &[cert_der.as_slice()], 1577836800, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::Expired));
}

// RFC 5280, Section 6.1.3: Verify Chain Not Yet Valid Leaf
#[test]
fn rfc5280_sec6_1_3_verify_chain_not_yet_valid_leaf_negative() {
    let verifier = DummyVerifier { result: true };
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    // 2030-01-01 to 2040-01-01
    let cert_der = make_test_cert_der(true, rsa_oid, b"300101000000Z", b"400101000000Z", Some("example.com"));

    // Now = 2020-01-01 (timestamp ~1577836800)
    let res = verify_chain(&[cert_der.as_slice()], &[cert_der.as_slice()], 1577836800, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::NotYetValid));
}

// RFC 6125, Section 6.4: Verify Chain Name Mismatch
#[test]
fn rfc6125_sec6_4_verify_chain_name_mismatch_negative() {
    let verifier = DummyVerifier { result: true };
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let cert_der = make_test_cert_der(true, rsa_oid, b"200101000000Z", b"300101000000Z", Some("example.com"));

    // Check against wrong host "other.com"
    let res = verify_chain(&[cert_der.as_slice()], &[cert_der.as_slice()], 1600000000, Host::Dns(b"other.com"), &verifier);
    assert_eq!(res, Err(Error::NameMismatch));
}

// RFC 5280, Section 6.1: Verify Chain Pinned Leaf Success
#[test]
fn rfc5280_sec6_1_verify_chain_pinned_leaf_positive() {
    let verifier = DummyVerifier { result: true };
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let cert_der = make_test_cert_der(true, rsa_oid, b"200101000000Z", b"300101000000Z", Some("example.com"));

    let leaf = verify_chain(&[cert_der.as_slice()], &[cert_der.as_slice()], 1600000000, Host::Dns(b"example.com"), &verifier)
        .expect("Pinned leaf matching host and time must verify");
    assert!(!leaf.spki.is_empty());
}

// RFC 5280, Section 6.1.3: Verify Chain Untrusted Issuer
#[test]
fn rfc5280_sec6_1_3_verify_chain_untrusted_issuer_negative() {
    let verifier = DummyVerifier { result: true };
    let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let cert_der = make_test_cert_der(true, rsa_oid, b"200101000000Z", b"300101000000Z", Some("example.com"));

    // Anchor list is empty -> path building fails to find anchor
    let res = verify_chain(&[cert_der.as_slice()], &[], 1600000000, Host::Dns(b"example.com"), &verifier);
    assert_eq!(res, Err(Error::UntrustedIssuer));
}