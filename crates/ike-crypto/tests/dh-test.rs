use ike_crypto::{DhGroup, Error};

#[test]
fn rfc7296_sec3_3_2_dh_from_id_supported_groups() {
    // RFC 7296, Section 3.3.2: Transform Type 4 identifies supported DH groups.
    assert_eq!(DhGroup::from_id(14), Ok(DhGroup::Modp2048));
    assert_eq!(DhGroup::from_id(15), Ok(DhGroup::Modp3072));
    assert_eq!(DhGroup::from_id(19), Ok(DhGroup::Ecp256));
}

#[test]
fn rfc7296_sec3_3_2_dh_from_id_rejects_unknown_groups() {
    // RFC 7296, Section 3.3.2: Unsupported Transform Type 4 IDs MUST fail.
    assert_eq!(DhGroup::from_id(0), Err(Error::Unsupported));
    assert_eq!(DhGroup::from_id(13), Err(Error::Unsupported));
    assert_eq!(DhGroup::from_id(65535), Err(Error::Unsupported));
}

#[test]
fn rfc3526_sec3_4_dh_modp_lengths() {
    // RFC 3526, Sections 3 and 4: Group 14 is 2048-bit and Group 15 is 3072-bit.
    assert_eq!(DhGroup::Modp2048.private_len(), 40);
    assert_eq!(DhGroup::Modp2048.public_len(), 256);
    assert_eq!(DhGroup::Modp2048.shared_len(), 256);

    assert_eq!(DhGroup::Modp3072.private_len(), 40);
    assert_eq!(DhGroup::Modp3072.public_len(), 384);
    assert_eq!(DhGroup::Modp3072.shared_len(), 384);
}

#[test]
fn rfc5903_sec7_dh_ecp256_lengths() {
    // RFC 5903, Section 7: P-256 coordinates are 32 octets each; shared secret is 32 octets.
    assert_eq!(DhGroup::Ecp256.private_len(), 32);
    assert_eq!(DhGroup::Ecp256.public_len(), 64);
    assert_eq!(DhGroup::Ecp256.shared_len(), 32);
}

#[test]
fn rfc3526_sec3_dh_modp2048_exchange_matches() {
    // RFC 3526, Section 3: Two peers using group 14 with the same peer public values derive the same secret.
    let group = DhGroup::Modp2048;
    let private_a = [0x05; 40];
    let private_b = [0x09; 40];
    let mut public_a = [0u8; 256];
    let mut public_b = [0u8; 256];

    assert_eq!(group.public(&private_a, &mut public_a).unwrap(), 256);
    assert_eq!(group.public(&private_b, &mut public_b).unwrap(), 256);

    let mut shared_a = [0u8; 256];
    let mut shared_b = [0u8; 256];

    assert_eq!(group.shared(&private_a, &public_b, &mut shared_a).unwrap(), 256);
    assert_eq!(group.shared(&private_b, &public_a, &mut shared_b).unwrap(), 256);
    assert_eq!(shared_a, shared_b);
}

#[test]
fn rfc3526_sec4_dh_modp3072_exchange_matches() {
    // RFC 3526, Section 4: Two peers using group 15 with the same peer public values derive the same secret.
    let group = DhGroup::Modp3072;
    let private_a = [0x05; 40];
    let private_b = [0x09; 40];
    let mut public_a = [0u8; 384];
    let mut public_b = [0u8; 384];

    assert_eq!(group.public(&private_a, &mut public_a).unwrap(), 384);
    assert_eq!(group.public(&private_b, &mut public_b).unwrap(), 384);

    let mut shared_a = [0u8; 384];
    let mut shared_b = [0u8; 384];

    assert_eq!(group.shared(&private_a, &public_b, &mut shared_a).unwrap(), 384);
    assert_eq!(group.shared(&private_b, &public_a, &mut shared_b).unwrap(), 384);
    assert_eq!(shared_a, shared_b);
}

#[test]
fn rfc5903_sec8_1_dh_ecp256_test_vector() {
    // RFC 5903, Section 8.1: P-256 initiator private and public values and shared secret x.
    let group = DhGroup::Ecp256;

    let private_i = [
        0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f,
        0x70, 0xa2, 0x92, 0xda, 0xa2, 0x31, 0x6d, 0xe5,
        0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49,
        0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d, 0x14, 0x33,
    ];

    let expected_public_i = [
        0xda, 0xd0, 0xb6, 0x53, 0x94, 0x22, 0x1c, 0xf9,
        0xb0, 0x51, 0xe1, 0xfe, 0xca, 0x57, 0x87, 0xd0,
        0x98, 0xdf, 0xe6, 0x37, 0xfc, 0x90, 0xb9, 0xef,
        0x94, 0x5d, 0x0c, 0x37, 0x72, 0x58, 0x11, 0x80,
        0x52, 0x71, 0xa0, 0x46, 0x1c, 0xdb, 0x82, 0x52,
        0xd6, 0x1f, 0x1c, 0x45, 0x6f, 0xa3, 0xe5, 0x9a,
        0xb1, 0xf4, 0x5b, 0x33, 0xac, 0xcf, 0x5f, 0x58,
        0x38, 0x9e, 0x05, 0x77, 0xb8, 0x99, 0x0b, 0xb3,
    ];

    let mut public_i = [0u8; 64];
    assert_eq!(group.public(&private_i, &mut public_i).unwrap(), 64);
    assert_eq!(public_i, expected_public_i);

    let peer_r = [
        0xd1, 0x2d, 0xfb, 0x52, 0x89, 0xc8, 0xd4, 0xf8,
        0x12, 0x08, 0xb7, 0x02, 0x70, 0x39, 0x8c, 0x34,
        0x22, 0x96, 0x97, 0x0a, 0x0b, 0xcc, 0xb7, 0x4c,
        0x73, 0x6f, 0xc7, 0x55, 0x44, 0x94, 0xbf, 0x63,
        0x56, 0xfb, 0xf3, 0xca, 0x36, 0x6c, 0xc2, 0x3e,
        0x81, 0x57, 0x85, 0x4c, 0x13, 0xc5, 0x8d, 0x6a,
        0xac, 0x23, 0xf0, 0x46, 0xad, 0xa3, 0x0f, 0x83,
        0x53, 0xe7, 0x4f, 0x33, 0x03, 0x98, 0x72, 0xab,
    ];

    let expected_shared = [
        0xd6, 0x84, 0x0f, 0x6b, 0x42, 0xf6, 0xed, 0xaf,
        0xd1, 0x31, 0x16, 0xe0, 0xe1, 0x25, 0x65, 0x20,
        0x2f, 0xef, 0x8e, 0x9e, 0xce, 0x7d, 0xce, 0x03,
        0x81, 0x24, 0x64, 0xd0, 0x4b, 0x94, 0x42, 0xde,
    ];

    let mut shared = [0u8; 32];
    assert_eq!(group.shared(&private_i, &peer_r, &mut shared).unwrap(), 32);
    assert_eq!(shared, expected_shared);
}

#[test]
fn rfc3526_sec8_dh_modp_rejects_wrong_private_lengths() {
    // RFC 3526, Section 8: MODP private exponents use 320 bits.
    for group in [DhGroup::Modp2048, DhGroup::Modp3072] {
        let mut out = [0u8; 384];
        assert_eq!(group.public(&[0x05; 39], &mut out), Err(Error::KeyLength));
        assert_eq!(group.public(&[0x05; 41], &mut out), Err(Error::KeyLength));
    }
}

#[test]
fn rfc5903_sec2_dh_ecp256_rejects_invalid_private_lengths_and_scalars() {
    // RFC 5903, Section 2: The P-256 scalar is 32 octets and must be in [1, n-1].
    let group = DhGroup::Ecp256;
    let mut out = [0u8; 64];

    assert_eq!(group.public(&[0x01; 31], &mut out), Err(Error::KeyLength));
    assert_eq!(group.public(&[0x00; 32], &mut out), Err(Error::PrivateKey));

    let mut n_minus_one = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    n_minus_one[31] -= 1;
    assert!(group.public(&n_minus_one, &mut out).is_ok());
}

#[test]
fn rfc6989_sec2_1_dh_modp_rejects_out_of_range_peers() {
    // RFC 6989, Section 2.1: A MODP peer public value must satisfy 1 < r < p-1.
    for group in [DhGroup::Modp2048, DhGroup::Modp3072] {
        let private = [0x05; 40];
        let public_len = group.public_len();
        let mut peer = vec![0u8; public_len];
        let mut shared = vec![0u8; public_len];

        peer.fill(0);
        assert_eq!(group.shared(&private, &peer, &mut shared), Err(Error::PublicValue));

        peer.fill(0);
        peer[public_len - 1] = 1;
        assert_eq!(group.shared(&private, &peer, &mut shared), Err(Error::PublicValue));

        peer.fill(0xff);
        assert_eq!(group.shared(&private, &peer, &mut shared), Err(Error::PublicValue));

        assert_eq!(
            group.shared(&private, &peer[..public_len - 1], &mut shared),
            Err(Error::PublicValue)
        );
    }
}

#[test]
fn rfc6989_sec2_3_dh_ecp256_rejects_invalid_peer_points() {
    // RFC 6989, Section 2.3: P-256 peer coordinates must represent a point on the curve.
    let group = DhGroup::Ecp256;
    let private = [0x05; 32];
    let mut shared = [0u8; 32];

    let mut compressed = [0u8; 65];
    compressed[0] = 0x02;
    assert_eq!(
        group.shared(&private, &compressed, &mut shared),
        Err(Error::PublicValue)
    );

    let off_curve = [0xff; 64];
    assert_eq!(
        group.shared(&private, &off_curve, &mut shared),
        Err(Error::PublicValue)
    );

    assert_eq!(
        group.shared(&private, &[0u8; 63], &mut shared),
        Err(Error::PublicValue)
    );
}

#[test]
fn rfc7296_sec3_4_dh_rejects_short_output_buffers() {
    // RFC 7296, Sections 3.4 and 2.14: Output buffers must have the full public/shared size.
    let private_modp = [0x05; 40];
    let mut public_modp = [0u8; 255];
    assert_eq!(
        DhGroup::Modp2048.public(&private_modp, &mut public_modp),
        Err(Error::BufferTooSmall)
    );

    let peer_modp = [0x09; 256];
    let mut shared_modp = [0u8; 255];
    assert_eq!(
        DhGroup::Modp2048.shared(&private_modp, &peer_modp, &mut shared_modp),
        Err(Error::BufferTooSmall)
    );

    let private_ecp = [0x05; 32];
    let mut public_ecp = [0u8; 63];
    assert_eq!(
        DhGroup::Ecp256.public(&private_ecp, &mut public_ecp),
        Err(Error::BufferTooSmall)
    );
}