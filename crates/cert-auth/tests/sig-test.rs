use cert_auth::{
    verify_auth, Error, Hash, SigAlg, Signature, SignedOctets, Verifier, HASH_ALGORITHMS,
};

struct DummyVerifier {
    result: bool,
}

impl Verifier for DummyVerifier {
    fn verify(&self, _alg: SigAlg, _spki: &[u8], _message: &[&[u8]], _signature: &[u8]) -> bool {
        self.result
    }
}

// Helper to construct DER Tag-Length-Value octets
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

// RFC 7427, Section 4: Hash Algorithm Identifiers Notification Constant
// "The hash algorithms offered in the SIGNATURE_HASH_ALGORITHMS notification are SHA-256, SHA-384, SHA-512 (values 2, 3, 4)"
#[test]
fn rfc7427_sec4_hash_algorithms_constant() {
    assert_eq!(HASH_ALGORITHMS, [0, 2, 0, 3, 0, 4]);
}

// RFC 7427, Section 3: Signature Algorithm Hash Extraction
// "Mapping from signature algorithms to their corresponding hash functions"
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

// RFC 7427, Section 3: Signature Algorithm ECDSA Predicate
// "True for ECDSA signature algorithms, false for RSA PKCS#1 v1.5"
#[test]
fn rfc7427_sec3_sigalg_is_ecdsa_predicate() {
    assert!(!SigAlg::RsaSha1.is_ecdsa());
    assert!(!SigAlg::RsaSha256.is_ecdsa());
    assert!(!SigAlg::RsaSha384.is_ecdsa());
    assert!(!SigAlg::RsaSha512.is_ecdsa());
    assert!(SigAlg::EcdsaSha256.is_ecdsa());
    assert!(SigAlg::EcdsaSha384.is_ecdsa());
    assert!(SigAlg::EcdsaSha512.is_ecdsa());
}

// RFC 5280, Section 4.1.1.2: AlgorithmIdentifier DER Parsing for RSA-SHA256 (Positive)
// OID 1.2.840.113549.1.1.11 = sha256WithRSAEncryption
#[test]
fn rfc5280_sec4_1_1_2_from_algorithm_identifier_rsa_sha256() {
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
    assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::RsaSha256));
}

// RFC 5280, Section 4.1.1.2: AlgorithmIdentifier DER Parsing for ECDSA-SHA384 (Positive)
// OID 1.2.840.10045.4.3.3 = ecdsa-with-SHA384
#[test]
fn rfc5280_sec4_1_1_2_from_algorithm_identifier_ecdsa_sha384() {
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
    assert_eq!(SigAlg::from_algorithm_identifier(&der), Ok(SigAlg::EcdsaSha384));
}

// RFC 5280, Section 4.1.1.2: AlgorithmIdentifier DER Parsing Unsupported OID (Negative)
// "Unknown signature algorithm OID returns UnsupportedAlgorithm"
#[test]
fn rfc5280_sec4_1_1_2_from_algorithm_identifier_unsupported_oid_negative() {
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x99];
    let der = enc_tlv(0x30, &enc_tlv(0x06, &oid));
    assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::UnsupportedAlgorithm));
}

// RFC 5280, Section 4.1.1.2: AlgorithmIdentifier DER Parsing Malformed Structure (Negative)
// "Non-SEQUENCE DER payload returns Malformed error"
#[test]
fn rfc5280_sec4_1_1_2_from_algorithm_identifier_malformed_der_negative() {
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let der = enc_tlv(0x04, &enc_tlv(0x06, &oid));
    assert_eq!(SigAlg::from_algorithm_identifier(&der), Err(Error::Malformed));
}

// RFC 7296, Section 3.8: Authentication Payload Method 1 Parsing (Positive)
// "Method 1: RSA Digital Signature with SHA-1"
#[test]
fn rfc7296_sec3_8_signature_parse_method1_rsa_sha1_positive() {
    let raw_sig = b"rsa_sha1_signature_bytes";
    let sig = Signature::parse(1, raw_sig).expect("Method 1 parsing should succeed");
    assert_eq!(sig.alg, SigAlg::RsaSha1);
    assert_eq!(sig.value, raw_sig);
}

// RFC 7296, Section 3.8: Authentication Payload Method 1 Empty Data (Negative)
// "Method 1 with empty data payload returns Malformed"
#[test]
fn rfc7296_sec3_8_signature_parse_method1_empty_data_negative() {
    assert_eq!(Signature::parse(1, &[]), Err(Error::Malformed));
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for RSA-SHA256 (Positive)
// "Method 14: ASN.1 Length | AlgorithmIdentifier | Signature Value"
#[test]
fn rfc7427_sec3_signature_parse_method14_rsa_sha256_positive() {
    let oid_rsa_sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_rsa_sha256));
    let sig_val = b"rsa_sha256_signature_val";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).expect("Method 14 RSA-SHA256 parsing should succeed");
    assert_eq!(sig.alg, SigAlg::RsaSha256);
    assert_eq!(sig.value, sig_val);
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for ECDSA-SHA256 (Positive)
// OID 1.2.840.10045.4.3.2 = ecdsa-with-SHA256
#[test]
fn rfc7427_sec3_signature_parse_method14_ecdsa_sha256_positive() {
    let oid_ecdsa_sha256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_ecdsa_sha256));
    let sig_val = b"ecdsa_sha256_der_sig";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).expect("Method 14 ECDSA-SHA256 parsing should succeed");
    assert_eq!(sig.alg, SigAlg::EcdsaSha256);
    assert_eq!(sig.value, sig_val);
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for RSA-SHA384 (Positive)
#[test]
fn rfc7427_sec3_signature_parse_method14_rsa_sha384_positive() {
    let oid_rsa_sha384 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_rsa_sha384));
    let sig_val = b"rsa_sha384_signature";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::RsaSha384);
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for RSA-SHA512 (Positive)
#[test]
fn rfc7427_sec3_signature_parse_method14_rsa_sha512_positive() {
    let oid_rsa_sha512 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_rsa_sha512));
    let sig_val = b"rsa_sha512_signature";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::RsaSha512);
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for ECDSA-SHA384 (Positive)
#[test]
fn rfc7427_sec3_signature_parse_method14_ecdsa_sha384_positive() {
    let oid_ecdsa_sha384 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_ecdsa_sha384));
    let sig_val = b"ecdsa_sha384_signature";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::EcdsaSha384);
}

// RFC 7427, Section 3: Digital Signature Method 14 Parsing for ECDSA-SHA512 (Positive)
#[test]
fn rfc7427_sec3_signature_parse_method14_ecdsa_sha512_positive() {
    let oid_ecdsa_sha512 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
    let alg_id = enc_tlv(0x30, &enc_tlv(0x06, &oid_ecdsa_sha512));
    let sig_val = b"ecdsa_sha512_signature";

    let mut payload = Vec::new();
    payload.push(alg_id.len() as u8);
    payload.extend_from_slice(&alg_id);
    payload.extend_from_slice(sig_val);

    let sig = Signature::parse(14, &payload).unwrap();
    assert_eq!(sig.alg, SigAlg::EcdsaSha512);
}

// RFC 7427, Section 3: Method 14 Payload Truncated Length (Negative)
// "Payload shorter than declared ASN.1 length prefix returns Malformed"
#[test]
fn rfc7427_sec3_signature_parse_method14_truncated_payload_negative() {
    let payload = [15, 1, 2, 3]; // len prefix 15, rest 3 bytes
    assert_eq!(Signature::parse(14, &payload), Err(Error::Malformed));
}

// RFC 7427, Section 3: Method 14 Empty Data Payload (Negative)
#[test]
fn rfc7427_sec3_signature_parse_method14_empty_data_negative() {
    assert_eq!(Signature::parse(14, &[]), Err(Error::Malformed));
}

// RFC 7296, Section 3.8: Authentication Payload Unsupported Method (Negative)
// "Methods other than 1 and 14 return UnsupportedMethod"
#[test]
fn rfc7296_sec3_8_signature_parse_unsupported_method_negative() {
    assert_eq!(Signature::parse(2, &[0x01]), Err(Error::UnsupportedMethod));
    assert_eq!(Signature::parse(99, &[0x01]), Err(Error::UnsupportedMethod));
}

// RFC 7296, Section 2.15: Octets Signed by Peer Structure
// "The signed octets are concatenation of RealMessage, Nonce, and prf(SK_p, ID)"
#[test]
fn rfc7296_sec2_15_signed_octets_parts() {
    let message = b"real_message_octets";
    let nonce = b"nonce_octets";
    let maced_id = b"maced_id_octets";

    let octets = SignedOctets {
        message,
        nonce,
        maced_id,
    };

    assert_eq!(
        octets.parts(),
        [message.as_slice(), nonce.as_slice(), maced_id.as_slice()]
    );
}

// RFC 7296, Section 2.15: Responder AUTH Signature Verification Success (Positive)
#[test]
fn rfc7296_sec2_15_verify_auth_success_positive() {
    let verifier = DummyVerifier { result: true };
    let spki = b"subject_public_key_info";
    let sig = Signature {
        alg: SigAlg::RsaSha256,
        value: b"signature_value",
    };
    let octets = SignedOctets {
        message: b"msg_data",
        nonce: b"nonce_data",
        maced_id: b"id_data",
    };

    assert_eq!(verify_auth(&verifier, spki, &sig, &octets), Ok(()));
}

// RFC 7296, Section 2.15: Responder AUTH Signature Verification Failure (Negative)
#[test]
fn rfc7296_sec2_15_verify_auth_bad_signature_negative() {
    let verifier = DummyVerifier { result: false };
    let spki = b"subject_public_key_info";
    let sig = Signature {
        alg: SigAlg::RsaSha256,
        value: b"invalid_signature_value",
    };
    let octets = SignedOctets {
        message: b"msg_data",
        nonce: b"nonce_data",
        maced_id: b"id_data",
    };

    assert_eq!(
        verify_auth(&verifier, spki, &sig, &octets),
        Err(Error::BadSignature)
    );
}