//! IKEv2 Mobility and Multihoming, RFC 4555: the notifications of the
//! initiator. The caller builds the INFORMATIONAL message; the NAT detection
//! hashes come from the `nat` crate.
#![no_std]
#![forbid(unsafe_code)]

/// Notify type MOBIKE_SUPPORTED (RFC 4555, section 3.1). It goes into the
/// first IKE_AUTH request and is looked for in the response
/// (RFC 4555, section 3.2).
pub const MOBIKE_SUPPORTED: u16 = 16396;
/// Notify type UPDATE_SA_ADDRESSES (RFC 4555, section 3.5).
pub const UPDATE_SA_ADDRESSES: u16 = 16400;
/// Notify type NAT_DETECTION_SOURCE_IP (RFC 4555, section 3.5; RFC 7296,
/// section 2.23).
pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
/// Notify type NAT_DETECTION_DESTINATION_IP (same sections).
pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;

/// True if a notification of the IKE_AUTH response is MOBIKE_SUPPORTED: the
/// peer agreed to MOBIKE (RFC 4555, section 3.2).
pub fn is_supported(notify_type: u16) -> bool {
    notify_type == MOBIKE_SUPPORTED
}

/// The notifications of an address update (RFC 4555, section 3.5): send them
/// in an INFORMATIONAL request from the new address, in an SK payload of the
/// existing IKE SA, with no other payloads.
#[derive(Debug, Clone, Copy)]
pub struct Update<'a> {
    /// `nat::detection_hash` of the new local address and port.
    pub source: &'a [u8; 20],
    /// `nat::detection_hash` of the peer address and port.
    pub destination: &'a [u8; 20],
}

impl<'a> Update<'a> {
    /// Notify types and their data, in the order to send them
    /// (RFC 4555, section 3.5).
    pub fn notifications(&self) -> [(u16, &'a [u8]); 3] {
        [
            (UPDATE_SA_ADDRESSES, &[]),
            (NAT_DETECTION_SOURCE_IP, self.source),
            (NAT_DETECTION_DESTINATION_IP, self.destination),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4555, Section 3.1 & Section 4.2.1: MOBIKE_SUPPORTED Notify Message Type is 16396.
    #[test]
    fn rfc4555_section_3_1_mobike_supported_constant_value() {
        assert_eq!(MOBIKE_SUPPORTED, 16396);
    }

    // RFC 4555, Section 3.5 & Section 4.2.4: UPDATE_SA_ADDRESSES Notify Message Type is 16400.
    #[test]
    fn rfc4555_section_3_5_update_sa_addresses_constant_value() {
        assert_eq!(UPDATE_SA_ADDRESSES, 16400);
    }

    // RFC 4555, Section 3.5 & RFC 7296, Section 2.23 & Section 3.10.1: NAT_DETECTION_SOURCE_IP Notify Message Type is 16388.
    #[test]
    fn rfc4555_section_3_5_nat_detection_source_ip_constant_value() {
        assert_eq!(NAT_DETECTION_SOURCE_IP, 16388);
    }

    // RFC 4555, Section 3.5 & RFC 7296, Section 2.23 & Section 3.10.1: NAT_DETECTION_DESTINATION_IP Notify Message Type is 16389.
    #[test]
    fn rfc4555_section_3_5_nat_detection_destination_ip_constant_value() {
        assert_eq!(NAT_DETECTION_DESTINATION_IP, 16389);
    }

    // RFC 4555, Section 3.2: is_supported MUST return true when notify_type is MOBIKE_SUPPORTED (16396).
    #[test]
    fn rfc4555_section_3_2_is_supported_positive_mobike_supported() {
        assert!(is_supported(MOBIKE_SUPPORTED));
    }

    // RFC 4555, Section 3.2: is_supported MUST return false for non-MOBIKE_SUPPORTED notify types.
    #[test]
    fn rfc4555_section_3_2_is_supported_negative_other_notify_types() {
        assert!(!is_supported(UPDATE_SA_ADDRESSES));
        assert!(!is_supported(NAT_DETECTION_SOURCE_IP));
        assert!(!is_supported(NAT_DETECTION_DESTINATION_IP));
        assert!(!is_supported(0));
        assert!(!is_supported(1));
        assert!(!is_supported(16384));
        assert!(!is_supported(u16::MAX));
    }

    // RFC 4555, Section 3.5: Update::notifications MUST return the three notifications in exact required sequence.
    #[test]
    fn rfc4555_section_3_5_update_notifications_structure_and_order() {
        let src_hash = [0x01u8; 20];
        let dst_hash = [0x02u8; 20];
        let update = Update {
            source: &src_hash,
            destination: &dst_hash,
        };

        let notifications = update.notifications();

        assert_eq!(notifications.len(), 3);
        assert_eq!(notifications[0], (UPDATE_SA_ADDRESSES, &[][..]));
        assert_eq!(notifications[1], (NAT_DETECTION_SOURCE_IP, &src_hash[..]));
        assert_eq!(notifications[2], (NAT_DETECTION_DESTINATION_IP, &dst_hash[..]));
    }

    // RFC 4555, Section 3.5 & Section 4.2.4 & RFC 7296 Section 2.23: Check notification payload data lengths.
    #[test]
    fn rfc4555_section_3_5_update_notifications_payload_lengths() {
        let src_hash = [0xaa; 20];
        let dst_hash = [0xbb; 20];
        let update = Update {
            source: &src_hash,
            destination: &dst_hash,
        };

        let [(type1, data1), (type2, data2), (type3, data3)] = update.notifications();

        assert_eq!(type1, UPDATE_SA_ADDRESSES);
        assert_eq!(data1.len(), 0);

        assert_eq!(type2, NAT_DETECTION_SOURCE_IP);
        assert_eq!(data2.len(), 20);

        assert_eq!(type3, NAT_DETECTION_DESTINATION_IP);
        assert_eq!(data3.len(), 20);
    }

    // RFC 4555, Section 3.5: Verify struct fields accessible on Update.
    #[test]
    fn rfc4555_section_3_5_update_struct_fields() {
        let src = [0x10; 20];
        let dst = [0x20; 20];
        let update = Update {
            source: &src,
            destination: &dst,
        };

        assert_eq!(update.source, &[0x10; 20]);
        assert_eq!(update.destination, &[0x20; 20]);
    }
}

