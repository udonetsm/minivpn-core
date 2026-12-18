use ike_wire::{sa, Error};

// RFC 7296, Section 3.3: Security Association Payload and Substructures
// "The Security Association (SA) payload, denoted SA in this document, is used to negotiate Security Associations."

#[test]
fn rfc7296_sec3_3_constants_verification() {
    // RFC 7296, Section 3.2: SA Payload Type is 33
    assert_eq!(sa::PAYLOAD, 33);

    // RFC 7296, Section 3.3.1: Protocol IDs
    assert_eq!(sa::PROTOCOL_IKE, 1);
    assert_eq!(sa::PROTOCOL_ESP, 3);

    // RFC 7296, Section 3.3.2: Transform Types
    assert_eq!(sa::ENCR, 1);
    assert_eq!(sa::PRF, 2);
    assert_eq!(sa::INTEG, 3);
    assert_eq!(sa::DH, 4);
    assert_eq!(sa::ESN, 5);

    // Transform IDs (RFC 7296, RFC 4106, RFC 4868, RFC 3526, RFC 5903)
    assert_eq!(sa::ENCR_AES_CBC, 12);
    assert_eq!(sa::PRF_HMAC_SHA1, 2);
    assert_eq!(sa::AUTH_HMAC_SHA1_96, 2);
    assert_eq!(sa::DH_MODP_2048, 14);
    assert_eq!(sa::ESN_NONE, 0);
    assert_eq!(sa::ENCR_AES_GCM_16, 20);
    assert_eq!(sa::PRF_HMAC_SHA2_256, 5);
    assert_eq!(sa::AUTH_HMAC_SHA2_256_128, 12);
    assert_eq!(sa::DH_MODP_3072, 15);
    assert_eq!(sa::DH_ECP_256, 19);
}

#[test]
fn rfc7296_sec3_3_single_proposal_parsing() {
    // RFC 7296, Section 3.3 & 3.3.1 & 3.3.2:
    // Build a valid SA body with 1 Proposal (IKE) containing 4 Transforms
    let transforms = [
        sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(256)),
        sa::Transform::new(sa::PRF, sa::PRF_HMAC_SHA2_256, None),
        sa::Transform::new(sa::INTEG, sa::AUTH_HMAC_SHA2_256_128, None),
        sa::Transform::new(sa::DH, sa::DH_MODP_2048, None),
    ];
    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &transforms,
    };

    let mut buf = [0u8; 128];
    let len = sa::write(&[offer], &mut buf).expect("Writing valid SA offer MUST succeed");

    let mut proposals = sa::Proposals::parse(&buf[..len]);
    let prop = proposals
        .next()
        .expect("Proposals iterator MUST yield proposal 1")
        .expect("Proposal parsing MUST succeed");

    assert_eq!(prop.num, 1);
    assert_eq!(prop.protocol, sa::PROTOCOL_IKE);
    assert!(prop.spi.is_empty());

    let parsed_transforms: Vec<_> = prop.transforms.map(|t| t.unwrap()).collect();
    assert_eq!(parsed_transforms.len(), 4);
    assert_eq!(parsed_transforms[0], transforms[0]);
    assert_eq!(parsed_transforms[1], transforms[1]);
    assert_eq!(parsed_transforms[2], transforms[2]);
    assert_eq!(parsed_transforms[3], transforms[3]);

    assert!(proposals.next().is_none(), "Iterator MUST terminate after last proposal");
}

#[test]
fn rfc7296_sec3_3_1_multiple_proposals_parsing() {
    // RFC 7296, Section 3.3.1: SA payload offering multiple proposals in sender's preference order
    let prop1_transforms = [
        sa::Transform::new(sa::ENCR, sa::ENCR_AES_GCM_16, Some(256)),
        sa::Transform::new(sa::PRF, sa::PRF_HMAC_SHA2_256, None),
        sa::Transform::new(sa::DH, sa::DH_ECP_256, None),
    ];
    let prop2_transforms = [
        sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(128)),
        sa::Transform::new(sa::INTEG, sa::AUTH_HMAC_SHA1_96, None),
    ];

    let esp_spi = [0x12, 0x34, 0x56, 0x78];
    let offers = [
        sa::Offer {
            num: 1,
            protocol: sa::PROTOCOL_IKE,
            spi: &[],
            transforms: &prop1_transforms,
        },
        sa::Offer {
            num: 2,
            protocol: sa::PROTOCOL_ESP,
            spi: &esp_spi,
            transforms: &prop2_transforms,
        },
    ];

    let mut buf = [0u8; 256];
    let len = sa::write(&offers, &mut buf).expect("Writing multiple offers MUST succeed");

    let mut proposals = sa::Proposals::parse(&buf[..len]);

    // First proposal
    let p1 = proposals.next().unwrap().unwrap();
    assert_eq!(p1.num, 1);
    assert_eq!(p1.protocol, sa::PROTOCOL_IKE);
    assert!(p1.spi.is_empty());
    let t1: Vec<_> = p1.transforms.map(|t| t.unwrap()).collect();
    assert_eq!(t1.len(), 3);
    assert_eq!(t1[0], prop1_transforms[0]);

    // Second proposal
    let p2 = proposals.next().unwrap().unwrap();
    assert_eq!(p2.num, 2);
    assert_eq!(p2.protocol, sa::PROTOCOL_ESP);
    assert_eq!(p2.spi, &esp_spi);
    let t2: Vec<_> = p2.transforms.map(|t| t.unwrap()).collect();
    assert_eq!(t2.len(), 2);
    assert_eq!(t2[0], prop2_transforms[0]);

    assert!(proposals.next().is_none());
}

#[test]
fn rfc7296_sec3_3_5_key_length_attribute_parsing() {
    // RFC 7296, Section 3.3.5: Data Attributes format
    // Key Length attribute is Type 14 in TV format (0x800E). Value is key length in bits.
    let transforms = [sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(128))];
    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &transforms,
    };

    let mut buf = [0u8; 64];
    let len = sa::write(&[offer], &mut buf).unwrap();

    let mut proposals = sa::Proposals::parse(&buf[..len]);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms_iter = prop.transforms;
    let transform = transforms_iter.next().unwrap().unwrap();

    assert_eq!(transform.kind, sa::ENCR);
    assert_eq!(transform.id, sa::ENCR_AES_CBC);
    assert_eq!(transform.key_bits, Some(128));
    assert!(!transform.unsupported);
}

#[test]
fn rfc7296_sec3_3_6_unsupported_or_repeated_attribute_flagged() {
    // RFC 7296, Section 3.3.6: If an attribute is repeated or unknown, transform MUST be marked unsupported
    // Manually construct a proposal with a transform that has duplicate Key Length attributes
    let mut buf = Vec::new();

    // Proposal 1 header: Last Substruc = 0, RESERVED = 0, Length = 24 (8 fixed + 16 transform)
    // Proposal Num = 1, Protocol ID = 1 (IKE), SPI Size = 0, Num Transforms = 1
    buf.extend_from_slice(&[0, 0, 0, 24, 1, 1, 0, 1]);

    // Transform header: Last Substruc = 0, RESERVED = 0, Length = 16
    // Transform Type = 1 (ENCR), RESERVED = 0, Transform ID = 12 (AES-CBC)
    buf.extend_from_slice(&[0, 0, 0, 16, 1, 0, 0, 12]);

    // Attribute 1: Key Length = 128 (0x800E, 0x0080)
    buf.extend_from_slice(&[0x80, 0x0e, 0x00, 0x80]);

    // Attribute 2 (Duplicate!): Key Length = 128 (0x800E, 0x0080)
    buf.extend_from_slice(&[0x80, 0x0e, 0x00, 0x80]);

    let mut proposals = sa::Proposals::parse(&buf);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms = prop.transforms;
    let transform = transforms.next().unwrap().unwrap();

    assert!(
        transform.unsupported,
        "Duplicate attribute MUST mark transform as unsupported per RFC 7296 Sec 3.3.6"
    );
}

#[test]
fn rfc7296_sec3_3_write_and_parse_roundtrip() {
    // RFC 7296, Section 3.3: Serialization and deserialization roundtrip
    let transforms = [
        sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(256)),
        sa::Transform::new(sa::PRF, sa::PRF_HMAC_SHA2_256, None),
        sa::Transform::new(sa::INTEG, sa::AUTH_HMAC_SHA2_256_128, None),
        sa::Transform::new(sa::DH, sa::DH_MODP_3072, None),
        sa::Transform::new(sa::ESN, sa::ESN_NONE, None),
    ];

    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &transforms,
    };

    let mut buf = [0u8; 128];
    let written = sa::write(&[offer], &mut buf).expect("Roundtrip write MUST succeed");

    let mut proposals = sa::Proposals::parse(&buf[..written]);
    let prop = proposals.next().unwrap().unwrap();

    let read_transforms: Vec<_> = prop.transforms.map(|t| t.unwrap()).collect();
    assert_eq!(read_transforms, transforms);
}

#[test]
fn rfc7296_sec3_3_empty_proposals_rejection() {
    // RFC 7296, Section 3.3: SA payload MUST contain at least one proposal
    let mut buf = [0u8; 64];
    let err = sa::write(&[], &mut buf).expect_err("Empty offers array MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);

    let mut proposals = sa::Proposals::parse(&[]);
    let err = proposals
        .next()
        .unwrap()
        .expect_err("Empty SA body MUST return Error::Malformed per RFC 7296 Sec 3.3");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_1_truncated_proposal_substructure() {
    // RFC 7296, Section 3.3.1: Proposal substructure shorter than FIXED_LEN (8 octets) MUST return Error::Malformed
    let short_body = [0u8; 7]; // 7 octets < 8
    let mut proposals = sa::Proposals::parse(&short_body);

    let err = proposals.next().unwrap().expect_err("Proposal shorter than 8 octets MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_1_invalid_proposal_length_exceeds_buffer() {
    // RFC 7296, Section 3.3.1: Proposal length exceeding available body size MUST return Error::Malformed
    let mut buf = [0u8; 12];
    buf[0] = 0; // Last Substruc: 0
    buf[1] = 0; // RESERVED: 0
    buf[2..4].copy_from_slice(&100u16.to_be_bytes()); // Length: 100 (exceeds buffer of 12)

    let mut proposals = sa::Proposals::parse(&buf);
    let err = proposals.next().unwrap().expect_err("Proposal length exceeding buffer size MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_1_invalid_last_substructure_flag() {
    // RFC 7296, Section 3.3.1: Last Substruc MUST be 0 (last) or 2 (more). Value 5 is invalid.
    let mut buf = [0u8; 16];
    buf[0] = 5; // Invalid Last Substruc value (neither 0 nor 2)
    buf[2..4].copy_from_slice(&16u16.to_be_bytes());

    let mut proposals = sa::Proposals::parse(&buf);
    let err = proposals.next().unwrap().expect_err("Invalid Last Substruc value MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_1_more_proposals_flag_with_no_remaining_bytes() {
    // RFC 7296, Section 3.3.1: Last Substruc = 2 claims more proposals follow, but buffer ends
    let mut buf = [0u8; 16];
    buf[0] = 2; // More proposals follow (2)
    buf[2..4].copy_from_slice(&16u16.to_be_bytes());
    buf[4..8].copy_from_slice(&[1, 1, 0, 1]); // Prop Num 1, Proto 1, SPI 0, 1 Transform
    buf[8..16].copy_from_slice(&[0, 0, 0, 8, 1, 0, 0, 12]); // Transform

    let mut proposals = sa::Proposals::parse(&buf);
    // Parse proposal 1 OK
    let _prop = proposals.next().unwrap().unwrap();

    // Next iteration MUST fail because Last Substruc said more proposals follow, but 0 octets remain
    let err = proposals.next().unwrap().expect_err("More proposals flag set with no trailing bytes MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_1_last_proposal_flag_with_trailing_bytes() {
    // RFC 7296, Section 3.3.1: Last Substruc = 0 claims last proposal, but trailing octets remain after proposal
    let mut buf = Vec::new();
    // Proposal 1: Last Substruc = 0, Length = 16
    buf.extend_from_slice(&[0, 0, 0, 16, 1, 1, 0, 1]);
    buf.extend_from_slice(&[0, 0, 0, 8, 1, 0, 0, 12]);
    // Trailing unparsed garbage bytes
    buf.extend_from_slice(&[0xFF, 0xFF]);

    let mut proposals = sa::Proposals::parse(&buf);
    let _prop = proposals.next().unwrap().unwrap();

    let err = proposals.next().unwrap().expect_err("Trailing bytes after last proposal MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_2_invalid_transform_last_substructure_flag() {
    // RFC 7296, Section 3.3.2: Transform Last Substruc MUST be 0 (last) or 3 (more). Value 1 is invalid.
    let mut buf = Vec::new();
    // Proposal 1: Last Substruc = 0, Length = 16
    buf.extend_from_slice(&[0, 0, 0, 16, 1, 1, 0, 1]);
    // Transform: Invalid Last Substruc = 1 (neither 0 nor 3)
    buf.extend_from_slice(&[1, 0, 0, 8, 1, 0, 0, 12]);

    let mut proposals = sa::Proposals::parse(&buf);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms = prop.transforms;

    let err = transforms.next().unwrap().expect_err("Invalid transform Last Substruc MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_2_transform_count_mismatch_too_few() {
    // RFC 7296, Section 3.3.1 & 3.3.2: Proposal header claims Num Transforms = 2, but only 1 transform is provided
    let mut buf = Vec::new();
    // Proposal 1: Num Transforms = 2, Last Substruc = 0, Length = 16
    buf.extend_from_slice(&[0, 0, 0, 16, 1, 1, 0, 2]);
    // Only 1 transform provided with Last Substruc = 0
    buf.extend_from_slice(&[0, 0, 0, 8, 1, 0, 0, 12]);

    let mut proposals = sa::Proposals::parse(&buf);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms = prop.transforms;

    let err = transforms.next().unwrap().expect_err("Transform count mismatch (fewer than Num Transforms) MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_2_transform_count_mismatch_too_many() {
    // RFC 7296, Section 3.3.1 & 3.3.2: Proposal header claims Num Transforms = 1, but 2 transforms are provided with Last Substruc = 3
    let mut buf = Vec::new();
    // Proposal 1: Num Transforms = 1, Last Substruc = 0, Length = 24
    buf.extend_from_slice(&[0, 0, 0, 24, 1, 1, 0, 1]);
    // Transform 1 with Last Substruc = 3 (claiming more transforms follow)
    buf.extend_from_slice(&[3, 0, 0, 8, 1, 0, 0, 12]);
    // Transform 2 with Last Substruc = 0
    buf.extend_from_slice(&[0, 0, 0, 8, 2, 0, 0, 2]);

    let mut proposals = sa::Proposals::parse(&buf);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms = prop.transforms;

    let err = transforms.next().unwrap().expect_err("Transform count mismatch (more than Num Transforms) MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_write_buffer_too_small() {
    // RFC 7296, Section 3.3: Destination buffer too small for SA payload write MUST return Error::BufferTooSmall
    let transforms = [sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(128))];
    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &transforms,
    };

    let mut buf = [0u8; 5]; // Buffer of 5 octets is too small for 20-octet SA proposal
    let err = sa::write(&[offer], &mut buf).expect_err("Insufficient output buffer MUST return Error::BufferTooSmall");
    assert_eq!(err, Error::BufferTooSmall);
}

#[test]
fn rfc7296_sec3_3_write_proposal_without_transforms_rejection() {
    // RFC 7296, Section 3.3.1: Proposal without transforms MUST return Error::Malformed
    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &[], // Empty transforms!
    };

    let mut buf = [0u8; 64];
    let err = sa::write(&[offer], &mut buf).expect_err("Proposal without transforms MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_write_unsupported_transform_rejection() {
    // RFC 7296, Section 3.3.6: Offer containing transform marked as unsupported MUST return Error::Malformed
    let mut bad_transform = sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(128));
    bad_transform.unsupported = true;

    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &[bad_transform],
    };

    let mut buf = [0u8; 64];
    let err = sa::write(&[offer], &mut buf).expect_err("Offer with unsupported transform MUST return Error::Malformed");
    assert_eq!(err, Error::Malformed);
}

#[test]
fn rfc7296_sec3_3_reserved_fields_sent_as_zero() {
    // RFC 7296, Section 3.3.1 & 3.3.2:
    // "RESERVED: MUST be sent as zero; MUST be ignored on receipt."
    let transforms = [sa::Transform::new(sa::ENCR, sa::ENCR_AES_CBC, Some(128))];
    let offer = sa::Offer {
        num: 1,
        protocol: sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &transforms,
    };

    let mut buf = [0u8; 64];
    let len = sa::write(&[offer], &mut buf).unwrap();
    let written = &buf[..len];

    // Proposal RESERVED field (octet 1) MUST be 0
    assert_eq!(written[1], 0, "Proposal RESERVED octet MUST be 0");

    // Transform RESERVED fields (octet 1 and octet 5 of transform substructure)
    let transform_bytes = &written[8..];
    assert_eq!(transform_bytes[1], 0, "Transform RESERVED octet 1 MUST be 0");
    assert_eq!(transform_bytes[5], 0, "Transform RESERVED octet 5 MUST be 0");
}

#[test]
fn rfc7296_sec3_3_5_tlv_attribute_parsing() {
    // RFC 7296, Section 3.3.5: Data Attributes format (AF=0, TLV format)
    // Proposal header: 8 octets, Transform header: 8 octets, TLV Attribute: 6 octets (2 type + 2 len + 2 val)
    // Total Transform Length = 14 octets, Total Proposal Length = 22 octets.
    let mut buf = Vec::new();
    // Proposal 1: Last Substruc = 0, Length = 22
    buf.extend_from_slice(&[0, 0, 0, 22, 1, 1, 0, 1]);

    // Transform: Last Substruc = 0, Length = 14
    buf.extend_from_slice(&[0, 0, 0, 14, 1, 0, 0, 12]);

    // Attribute: AF = 0, Type = 99 (0x00, 0x63), Length = 2 (0x00, 0x02), Value = [0xAA, 0xBB]
    buf.extend_from_slice(&[0x00, 0x63, 0x00, 0x02, 0xAA, 0xBB]);

    let mut proposals = sa::Proposals::parse(&buf);
    let prop = proposals.next().unwrap().unwrap();
    let mut transforms = prop.transforms;
    let t = transforms.next().unwrap().unwrap();

    assert_eq!(t.kind, sa::ENCR);
    assert_eq!(t.id, sa::ENCR_AES_CBC);
    assert!(t.unsupported, "Unknown TLV attribute MUST set unsupported = true per RFC 7296 Sec 3.3.6");
}