#[path = "../src/der.rs"]
mod der;

use cert_auth::Error;
use der::*;

// RFC 5280, Section 4.1: Integration Verification of DER Constant Values
#[test]
fn rfc5280_sec4_1_der_constants_integration() {
    assert_eq!(BOOLEAN, 0x01);
    assert_eq!(INTEGER, 0x02);
    assert_eq!(BIT_STRING, 0x03);
    assert_eq!(OCTET_STRING, 0x04);
    assert_eq!(OID, 0x06);
    assert_eq!(UTC_TIME, 0x17);
    assert_eq!(GENERALIZED_TIME, 0x18);
    assert_eq!(SEQUENCE, 0x30);
}

// ITU-T X.690, Section 8.1.3: Integration Parsing DER TLV Sequence
#[test]
fn rfc_x690_sec8_1_3_integration_parse_der_sequence() {
    let seq_content = [
        INTEGER, 0x01, 42,
        OCTET_STRING, 0x02, 0xAA, 0xBB,
    ];
    let seq_der = [
        SEQUENCE, 0x07,
        INTEGER, 0x01, 42,
        OCTET_STRING, 0x02, 0xAA, 0xBB,
    ];

    let (tlv, rest) = take(&seq_der).expect("SEQUENCE parsing should succeed");
    assert_eq!(tlv.tag, SEQUENCE);
    assert_eq!(tlv.value, &seq_content);
    assert!(rest.is_empty());

    let mut reader = Reader::new(tlv.value);
    let int_tlv = reader.expect(INTEGER).expect("INTEGER expected");
    let int_val = small_uint(&int_tlv).expect("small_uint parsing integer 42");
    assert_eq!(int_val, 42);

    let oct_tlv = reader.expect(OCTET_STRING).expect("OCTET_STRING expected");
    assert_eq!(oct_tlv.value, &[0xAA, 0xBB]);

    assert_eq!(reader.finish(), Ok(()));
}

// ITU-T X.690, Section 8.1.3: Integration Parsing Truncated Sequence Content
#[test]
fn rfc_x690_sec8_1_3_integration_parse_truncated_sequence_content_negative() {
    let seq_content_truncated = [
        INTEGER, 0x05, 0x01, // Truncated integer (declared 5, provided 1)
    ];
    let mut reader = Reader::new(&seq_content_truncated);
    let res = reader.any();
    assert_eq!(res.unwrap_err(), Error::Malformed);
}

// ITU-T X.690, Section 8.3: Integration Parsing Small Uint Boundaries
#[test]
fn rfc_x690_sec8_3_integration_small_uint_boundaries() {
    let zero_der = [INTEGER, 0x01, 0x00];
    let (zero_tlv, _) = take(&zero_der).unwrap();
    assert_eq!(small_uint(&zero_tlv), Ok(0));

    let max_der = [INTEGER, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
    let (max_tlv, _) = take(&max_der).unwrap();
    assert_eq!(small_uint(&max_tlv), Ok(0xFFFFFFFF));
}