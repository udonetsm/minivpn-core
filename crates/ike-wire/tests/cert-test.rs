use ike_wire::{cert, Error};

// RFC 7296, Section 3.6: Certificate Payload
// "The Certificate payload, denoted CERT in this document, provides a means to
// transport certificates or other authentication-related information."
//
// RFC 7296, Section 3.7: Certificate Request Payload
// "The Certificate Request payload, denoted CERTREQ in this document, provides
// a means to request preferred certificates."
//
// Certificate Payload Body (RFC 7296, Section 3.6):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Cert Encoding |                                               |
// +-+-+-+-+-+-+-+-+                                               |
// ~                       Certificate Data                        ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Certificate Request Payload Body (RFC 7296, Section 3.7):
//                     1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Next Payload  |C| RESERVED    |         Payload Length        |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Cert Encoding |                                               |
// +-+-+-+-+-+-+-+-+                                               |
// ~                    Certification Authority                    ~
// |                                                               |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

// --- RFC Constants Tests ---

#[test]
fn rfc7296_sec3_6_cert_payload_type_constant() {
    // RFC 7296, Section 3.6: Certificate payload type is 37 (CERT)
    assert_eq!(cert::PAYLOAD, 37);
}

#[test]
fn rfc7296_sec3_7_certreq_payload_type_constant() {
    // RFC 7296, Section 3.7: Certificate Request payload type is 38 (CERTREQ)
    assert_eq!(cert::PAYLOAD_REQUEST, 38);
}

#[test]
fn rfc7296_sec3_6_x509_signature_encoding_constant() {
    // RFC 7296, Section 3.6: "X.509 Certificate - Signature" encoding value is 4
    assert_eq!(cert::X509_SIGNATURE, 4);
}

#[test]
fn rfc7296_sec3_6_crl_encoding_constant() {
    // RFC 7296, Section 3.6: "Certificate Revocation List (CRL)" encoding value is 6
    assert_eq!(cert::CRL, 6);
}

#[test]
fn rfc7296_sec3_6_hash_and_url_encoding_constant() {
    // RFC 7296, Section 3.6: "Hash and URL of X.509 certificate" encoding value is 11
    assert_eq!(cert::HASH_AND_URL, 11);
}

#[test]
fn rfc7296_sec3_6_hash_and_url_bundle_encoding_constant() {
    // RFC 7296, Section 3.6: "Hash and URL of X.509 certificate bundle" encoding value is 12
    assert_eq!(cert::HASH_AND_URL_BUNDLE, 12);
}

#[test]
fn rfc7296_sec3_7_authority_len_constant() {
    // RFC 7296, Section 3.7: SHA-1 hash of Subject Public Key Info length is 20 octets
    assert_eq!(cert::AUTHORITY_LEN, 20);
}

// --- Certificate (CERT) Payload Tests (RFC 7296, Section 3.6) ---

#[test]
fn rfc7296_sec3_6_valid_cert_payload_parsing_x509() {
    // RFC 7296, Section 3.6: Parse valid CERT body with X.509 Signature encoding (4)
    let cert_data = [0x30, 0x82, 0x01, 0x0A, 0xAA, 0xBB];
    let mut body = Vec::with_capacity(1 + cert_data.len());
    body.push(4); // Encoding: X.509 Certificate - Signature (4)
    body.extend_from_slice(&cert_data);

    let parsed = cert::Cert::parse(&body).expect("Valid CERT body MUST be parsed successfully");
    assert_eq!(parsed.encoding, 4);
    assert_eq!(parsed.data, &cert_data);
}

#[test]
fn rfc7296_sec3_6_valid_cert_payload_parsing_crl() {
    // RFC 7296, Section 3.6: Parse valid CERT body with CRL encoding (6)
    let crl_data = [0x30, 0x10, 0x01, 0x02];
    let mut body = Vec::with_capacity(1 + crl_data.len());
    body.push(6); // Encoding: CRL (6)
    body.extend_from_slice(&crl_data);

    let parsed = cert::Cert::parse(&body).expect("Valid CERT body with CRL encoding MUST be parsed successfully");
    assert_eq!(parsed.encoding, 6);
    assert_eq!(parsed.data, &crl_data);
}

#[test]
fn rfc7296_sec3_6_cert_empty_body_rejection() {
    // RFC 7296, Section 3.6: Empty CERT body MUST return Error::Malformed
    let empty = [];
    let err = cert::Cert::parse(&empty).expect_err("Empty CERT body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_6_cert_empty_data_rejection() {
    // RFC 7296, Section 3.6: CERT body containing only 1 octet (encoding) without Certificate Data MUST be rejected
    let body = [4]; // Encoding = 4, data = empty
    let err = cert::Cert::parse(&body).expect_err("CERT body with empty Certificate Data MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_6_valid_cert_write() {
    // RFC 7296, Section 3.6: Serialization of valid CERT payload body
    let cert_data = [0xDE, 0xAD, 0xBE, 0xEF];
    let cert_obj = cert::Cert {
        encoding: 4,
        data: &cert_data,
    };

    let mut buf = [0u8; 16];
    let len = cert_obj.write(&mut buf).expect("Writing valid CERT payload MUST succeed");

    assert_eq!(len, 1 + cert_data.len());
    assert_eq!(buf[0], 4);
    assert_eq!(&buf[1..len], &cert_data);
}

#[test]
fn rfc7296_sec3_6_cert_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.6: CERT payload serialization and parsing roundtrip
    let orig_data = [0x01, 0x02, 0x03, 0x04, 0x05];
    let orig_cert = cert::Cert {
        encoding: 4,
        data: &orig_data,
    };

    let mut buf = [0u8; 16];
    let len = orig_cert.write(&mut buf).expect("Write MUST succeed");

    let parsed_cert = cert::Cert::parse(&buf[..len]).expect("Parse of serialized buffer MUST succeed");
    assert_eq!(parsed_cert.encoding, orig_cert.encoding);
    assert_eq!(parsed_cert.data, orig_cert.data);
}

#[test]
fn rfc7296_sec3_6_cert_write_empty_data_rejection() {
    // RFC 7296, Section 3.6: Writing CERT payload with empty Certificate Data MUST fail
    let cert_obj = cert::Cert {
        encoding: 4,
        data: &[],
    };

    let mut buf = [0u8; 16];
    let err = cert_obj.write(&mut buf).expect_err("Writing CERT payload with empty data MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_6_cert_write_buffer_too_small() {
    // RFC 7296, Section 3.6: Buffer smaller than 1 + data.len() MUST return BufferTooSmall
    let cert_data = [0x01, 0x02, 0x03, 0x04, 0x05];
    let cert_obj = cert::Cert {
        encoding: 4,
        data: &cert_data,
    };

    let mut buf = [0u8; 5]; // Needs 1 + 5 = 6 octets, buffer is 5
    let err = cert_obj.write(&mut buf).expect_err("Writing to a small buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

// --- Certificate Request (CERTREQ) Payload Tests (RFC 7296, Section 3.7) ---

#[test]
fn rfc7296_sec3_7_valid_certreq_empty_authorities_x509() {
    // RFC 7296, Section 3.7: "This field MAY be empty (zero octets), indicating that any authority is acceptable."
    let body = [4]; // Encoding = X.509 Certificate - Signature (4), Authorities = empty
    let parsed = cert::CertRequest::parse(&body).expect("CERTREQ with empty authorities MUST be parsed successfully");

    assert_eq!(parsed.encoding, 4);
    assert!(parsed.authorities.is_empty());
}

#[test]
fn rfc7296_sec3_7_valid_certreq_single_authority_x509() {
    // RFC 7296, Section 3.7: For X.509 encodings, Certification Authority is a list of 20-octet SHA-1 hashes
    let auth_hash = [0xABu8; 20];
    let mut body = Vec::with_capacity(1 + 20);
    body.push(4); // Encoding: X.509 Certificate - Signature (4)
    body.extend_from_slice(&auth_hash);

    let parsed = cert::CertRequest::parse(&body).expect("Valid CERTREQ with 1 authority hash MUST be parsed successfully");
    assert_eq!(parsed.encoding, 4);
    assert_eq!(parsed.authorities, &auth_hash);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_multiple_authorities_x509() {
    // RFC 7296, Section 3.7: Multiple concatenated 20-octet authority hashes (40 octets total)
    let auth_hashes = [0x77u8; 40];
    let mut body = Vec::with_capacity(1 + 40);
    body.push(4);
    body.extend_from_slice(&auth_hashes);

    let parsed = cert::CertRequest::parse(&body).expect("Valid CERTREQ with 2 authority hashes MUST be parsed successfully");
    assert_eq!(parsed.encoding, 4);
    assert_eq!(parsed.authorities, &auth_hashes);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_authority_hash_and_url() {
    // RFC 7296, Section 3.7: Encoding 11 (Hash and URL of X.509 certificate) requires 20-octet authority hashes
    let auth_hash = [0x11u8; 20];
    let mut body = Vec::with_capacity(1 + 20);
    body.push(11); // Encoding 11: Hash and URL of X.509 certificate
    body.extend_from_slice(&auth_hash);

    let parsed = cert::CertRequest::parse(&body).expect("Valid CERTREQ with encoding 11 MUST be parsed successfully");
    assert_eq!(parsed.encoding, 11);
    assert_eq!(parsed.authorities, &auth_hash);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_authority_hash_and_url_bundle() {
    // RFC 7296, Section 3.7: Encoding 12 (Hash and URL of X.509 certificate bundle) requires 20-octet authority hashes
    let auth_hash = [0x22u8; 20];
    let mut body = Vec::with_capacity(1 + 20);
    body.push(12); // Encoding 12: Hash and URL of X.509 certificate bundle
    body.extend_from_slice(&auth_hash);

    let parsed = cert::CertRequest::parse(&body).expect("Valid CERTREQ with encoding 12 MUST be parsed successfully");
    assert_eq!(parsed.encoding, 12);
    assert_eq!(parsed.authorities, &auth_hash);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_non_x509_arbitrary_authority_len() {
    // RFC 7296, Section 3.7: "other encodings are not defined and pass as is"
    // PGP Certificate (encoding 2) is non-X.509, so authority length is not required to be a multiple of 20.
    let arbitrary_auth = [0x55u8; 15]; // 15 bytes (not a multiple of 20)
    let mut body = Vec::with_capacity(1 + 15);
    body.push(2); // Encoding: PGP Certificate (2)
    body.extend_from_slice(&arbitrary_auth);

    let parsed = cert::CertRequest::parse(&body).expect("Non-X.509 CERTREQ with arbitrary authority length MUST be parsed successfully");
    assert_eq!(parsed.encoding, 2);
    assert_eq!(parsed.authorities, &arbitrary_auth);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_wap_digital_cert_arbitrary_authority_len() {
    // RFC 7296, Section 3.7: Encoding 13 is WAP Digital Certificate (non-X.509), so authority length is not constrained to multiples of 20.
    let arbitrary_auth = [0xAAu8; 10]; // 10 bytes (not a multiple of 20)
    let mut body = Vec::with_capacity(1 + 10);
    body.push(13); // Encoding 13: WAP Digital Certificate (non-X.509 per RFC 7296)
    body.extend_from_slice(&arbitrary_auth);

    let parsed = cert::CertRequest::parse(&body).expect("Non-X.509 CERTREQ with encoding 13 MUST be parsed successfully with any authority length");
    assert_eq!(parsed.encoding, 13);
    assert_eq!(parsed.authorities, &arbitrary_auth);
}

#[test]
fn rfc7296_sec3_7_certreq_empty_body_rejection() {
    // RFC 7296, Section 3.7: Empty CERTREQ body MUST return Error::Malformed
    let empty = [];
    let err = cert::CertRequest::parse(&empty).expect_err("Empty CERTREQ body MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_7_certreq_x509_invalid_authority_len_truncated() {
    // RFC 7296, Section 3.7: For X.509 encodings (e.g. 4), authority length MUST be a multiple of 20.
    // 10 octets is not a multiple of 20 -> MUST return Error::Malformed.
    let invalid_auth = [0xFFu8; 10];
    let mut body = Vec::with_capacity(1 + 10);
    body.push(4);
    body.extend_from_slice(&invalid_auth);

    let err = cert::CertRequest::parse(&body).expect_err("X.509 CERTREQ with 10 octets authority length MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_7_certreq_x509_invalid_authority_len_excess() {
    // RFC 7296, Section 3.7: For X.509 encodings (e.g. 4), authority length MUST be a multiple of 20.
    // 25 octets is not a multiple of 20 -> MUST return Error::Malformed.
    let invalid_auth = [0xEEu8; 25];
    let mut body = Vec::with_capacity(1 + 25);
    body.push(4);
    body.extend_from_slice(&invalid_auth);

    let err = cert::CertRequest::parse(&body).expect_err("X.509 CERTREQ with 25 octets authority length MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_7_certreq_hash_and_url_invalid_authority_len() {
    // RFC 7296, Section 3.7: Hash and URL of X.509 certificate (encoding 11) is an X.509 encoding,
    // so authority length MUST be a multiple of 20. 15 octets MUST return Error::Malformed.
    let invalid_auth = [0x33u8; 15];
    let mut body = Vec::with_capacity(1 + 15);
    body.push(11); // Encoding 11: Hash and URL of X.509 certificate
    body.extend_from_slice(&invalid_auth);

    let err = cert::CertRequest::parse(&body).expect_err("X.509 Hash and URL CERTREQ (encoding 11) with invalid authority length MUST be rejected");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_7_valid_certreq_write() {
    // RFC 7296, Section 3.7: Serialization of valid CERTREQ payload body
    let auth_hash = [0x99u8; 20];
    let req_obj = cert::CertRequest {
        encoding: 4,
        authorities: &auth_hash,
    };

    let mut buf = [0u8; 32];
    let len = req_obj.write(&mut buf).expect("Writing valid CERTREQ payload MUST succeed");

    assert_eq!(len, 1 + 20);
    assert_eq!(buf[0], 4);
    assert_eq!(&buf[1..len], &auth_hash);
}

#[test]
fn rfc7296_sec3_7_certreq_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.7: CERTREQ payload serialization and parsing roundtrip
    let auth_hash = [0x88u8; 20];
    let orig_req = cert::CertRequest {
        encoding: 4,
        authorities: &auth_hash,
    };

    let mut buf = [0u8; 32];
    let len = orig_req.write(&mut buf).expect("Write MUST succeed");

    let parsed_req = cert::CertRequest::parse(&buf[..len]).expect("Parse of serialized CERTREQ buffer MUST succeed");
    assert_eq!(parsed_req.encoding, orig_req.encoding);
    assert_eq!(parsed_req.authorities, orig_req.authorities);
}

#[test]
fn rfc7296_sec3_7_certreq_write_invalid_x509_authority_len_rejection() {
    // RFC 7296, Section 3.7: Writing CERTREQ payload with invalid authority length for X.509 MUST fail
    let invalid_auth = [0x11u8; 15]; // Not a multiple of 20
    let req_obj = cert::CertRequest {
        encoding: 4,
        authorities: &invalid_auth,
    };

    let mut buf = [0u8; 32];
    let err = req_obj.write(&mut buf).expect_err("Writing CERTREQ with invalid X.509 authority length MUST fail");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_7_certreq_write_buffer_too_small() {
    // RFC 7296, Section 3.7: Writing CERTREQ to buffer smaller than 1 + authorities.len() MUST return BufferTooSmall
    let auth_hash = [0xAAu8; 20];
    let req_obj = cert::CertRequest {
        encoding: 4,
        authorities: &auth_hash,
    };

    let mut buf = [0u8; 15]; // Needs 21 octets, buffer is 15
    let err = req_obj.write(&mut buf).expect_err("Writing to a small buffer MUST return BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}