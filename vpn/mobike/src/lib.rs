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
