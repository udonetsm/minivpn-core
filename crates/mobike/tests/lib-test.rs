use mobike::{
    is_supported, Update, MOBIKE_SUPPORTED, NAT_DETECTION_DESTINATION_IP, NAT_DETECTION_SOURCE_IP,
    UPDATE_SA_ADDRESSES,
};

// RFC 4555, Section 3.1 & Section 4.2.1: MOBIKE_SUPPORTED Notify Message Type MUST be 16396.
#[test]
fn rfc4555_section_3_1_mobike_supported_constant() {
    assert_eq!(MOBIKE_SUPPORTED, 16396);
}

// RFC 4555, Section 3.5 & Section 4.2.4: UPDATE_SA_ADDRESSES Notify Message Type MUST be 16400.
#[test]
fn rfc4555_section_3_5_update_sa_addresses_constant() {
    assert_eq!(UPDATE_SA_ADDRESSES, 16400);
}

// RFC 4555, Section 3.5 & RFC 7296, Section 2.23: NAT_DETECTION_SOURCE_IP Notify Message Type MUST be 16388.
#[test]
fn rfc4555_section_3_5_nat_detection_source_ip_constant() {
    assert_eq!(NAT_DETECTION_SOURCE_IP, 16388);
}

// RFC 4555, Section 3.5 & RFC 7296, Section 2.23: NAT_DETECTION_DESTINATION_IP Notify Message Type MUST be 16389.
#[test]
fn rfc4555_section_3_5_nat_detection_destination_ip_constant() {
    assert_eq!(NAT_DETECTION_DESTINATION_IP, 16389);
}

// RFC 4555, Section 3.2: Signalling Support for MOBIKE.
// MOBIKE_SUPPORTED (16396) notification indicates that the peer supports MOBIKE.
#[test]
fn rfc4555_section_3_2_is_supported_valid_mobike_supported() {
    assert!(
        is_supported(MOBIKE_SUPPORTED),
        "is_supported MUST return true for MOBIKE_SUPPORTED notification type"
    );
}

// RFC 4555, Section 3.2: is_supported MUST return false for any other status or error notify types.
#[test]
fn rfc4555_section_3_2_is_supported_invalid_notify_types() {
    let non_mobike_types = [
        0,
        1,
        14,    // NO_PROPOSAL_CHOSEN
        40,    // UNACCEPTABLE_ADDRESSES (RFC 4555 Section 4.1.1)
        41,    // UNEXPECTED_NAT_DETECTED (RFC 4555 Section 4.1.2)
        16384,
        NAT_DETECTION_SOURCE_IP,       // 16388
        NAT_DETECTION_DESTINATION_IP,  // 16389
        16397, // ADDITIONAL_IP4_ADDRESS (RFC 4555 Section 4.2.2)
        16398, // ADDITIONAL_IP6_ADDRESS (RFC 4555 Section 4.2.2)
        16399, // NO_ADDITIONAL_ADDRESSES (RFC 4555 Section 4.2.3)
        UPDATE_SA_ADDRESSES,          // 16400
        16401, // COOKIE2 (RFC 4555 Section 4.2.5)
        16402, // NO_NATS_ALLOWED (RFC 4555 Section 4.2.6)
        u16::MAX,
    ];

    for &kind in &non_mobike_types {
        assert!(
            !is_supported(kind),
            "is_supported MUST return false for notify type {kind}"
        );
    }
}

// RFC 4555, Section 3.5: Changing Addresses in IPsec SAs.
// The INFORMATIONAL request for updating addresses MUST contain UPDATE_SA_ADDRESSES,
// NAT_DETECTION_SOURCE_IP, and NAT_DETECTION_DESTINATION_IP notifications in order.
#[test]
fn rfc4555_section_3_5_update_notifications_sequence_and_hashes() {
    let source_hash = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22,
        0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb,
    ];
    let dest_hash = [
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x00, 0x11,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xcc, 0xdd,
    ];

    let update = Update {
        source: &source_hash,
        destination: &dest_hash,
    };

    let notifs = update.notifications();

    // Verify notification array length
    assert_eq!(notifs.len(), 3);

    // First notification: UPDATE_SA_ADDRESSES (16400)
    assert_eq!(
        notifs[0].0, UPDATE_SA_ADDRESSES,
        "First notification MUST be UPDATE_SA_ADDRESSES per RFC 4555 Section 3.5"
    );

    // Second notification: NAT_DETECTION_SOURCE_IP (16388) with local SHA-1 hash
    assert_eq!(
        notifs[1].0, NAT_DETECTION_SOURCE_IP,
        "Second notification MUST be NAT_DETECTION_SOURCE_IP per RFC 4555 Section 3.5"
    );
    assert_eq!(
        notifs[1].1, &source_hash[..],
        "NAT_DETECTION_SOURCE_IP payload MUST match the provided source hash"
    );

    // Third notification: NAT_DETECTION_DESTINATION_IP (16389) with peer SHA-1 hash
    assert_eq!(
        notifs[2].0, NAT_DETECTION_DESTINATION_IP,
        "Third notification MUST be NAT_DETECTION_DESTINATION_IP per RFC 4555 Section 3.5"
    );
    assert_eq!(
        notifs[2].1, &dest_hash[..],
        "NAT_DETECTION_DESTINATION_IP payload MUST match the provided destination hash"
    );
}

// RFC 4555, Section 4.2.4: UPDATE_SA_ADDRESSES Notify Payload.
// "There is no data associated with this Notify type."
#[test]
fn rfc4555_section_3_5_update_notifications_empty_update_sa_addresses_payload() {
    let src_hash = [0u8; 20];
    let dst_hash = [0u8; 20];
    let update = Update {
        source: &src_hash,
        destination: &dst_hash,
    };

    let notifs = update.notifications();
    assert!(
        notifs[0].1.is_empty(),
        "UPDATE_SA_ADDRESSES notification payload MUST be empty per RFC 4555 Section 4.2.4"
    );
}

// RFC 7296, Section 2.23 & RFC 4555, Section 3.5: NAT Detection Payload Data Format.
// SHA-1 NAT detection hash payload length MUST be exactly 20 octets.
#[test]
fn rfc4555_section_3_5_update_notifications_nat_detection_hash_length() {
    let src_hash = [0xffu8; 20];
    let dst_hash = [0xeeu8; 20];
    let update = Update {
        source: &src_hash,
        destination: &dst_hash,
    };

    let notifs = update.notifications();
    assert_eq!(
        notifs[1].1.len(), 20,
        "NAT_DETECTION_SOURCE_IP payload length MUST be 20 octets (SHA-1 hash)"
    );
    assert_eq!(
        notifs[2].1.len(), 20,
        "NAT_DETECTION_DESTINATION_IP payload length MUST be 20 octets (SHA-1 hash)"
    );
}