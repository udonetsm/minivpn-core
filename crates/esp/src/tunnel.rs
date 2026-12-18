//! Tunnel mode payload: removal of TFC padding (RFC 4303, section 2.7).

use crate::{Error, Opened};

/// Next Header of an inner IPv4 packet.
const IPV4: u8 = 4;
/// Next Header of an inner IPv6 packet.
const IPV6: u8 = 41;
/// Minimal IPv4 header (RFC 791, section 3.1).
const IPV4_HEADER: usize = 20;
/// Fixed IPv6 header (RFC 8200, section 3).
const IPV6_HEADER: usize = 40;

impl<'a> Opened<'a> {
    /// Cuts the payload to the length announced by the inner IP header, which
    /// drops TFC padding (RFC 4303, section 2.7). Payloads that are not IP
    /// are returned unchanged.
    pub fn inner_packet(&self) -> Result<&'a [u8], Error> {
        let data = self.payload;
        let total = match self.next_header {
            IPV4 if data.len() >= IPV4_HEADER && data[0] >> 4 == 4 => {
                let total = usize::from(u16::from_be_bytes([data[2], data[3]]));
                Some(total).filter(|&n| n >= IPV4_HEADER)
            }
            IPV6 if data.len() >= IPV6_HEADER && data[0] >> 4 == 6 => {
                Some(IPV6_HEADER + usize::from(u16::from_be_bytes([data[4], data[5]])))
            }
            IPV4 | IPV6 => None,
            _ => return Ok(data),
        };
        total.and_then(|n| data.get(..n)).ok_or(Error::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4303, section 2.7: IPv4 protocol number is 4.
    #[test]
    fn rfc4303_2_7_unit_ipv4_constant() {
        assert_eq!(IPV4, 4);
    }

    // RFC 4303, section 2.7: IPv6 protocol number is 41.
    #[test]
    fn rfc4303_2_7_unit_ipv6_constant() {
        assert_eq!(IPV6, 41);
    }

    // RFC 791, section 3.1: Minimum IPv4 header length is 20 octets.
    #[test]
    fn rfc791_3_1_unit_ipv4_header_min_len_constant() {
        assert_eq!(IPV4_HEADER, 20);
    }

    // RFC 8200, section 3: Fixed IPv6 header length is 40 octets.
    #[test]
    fn rfc8200_3_unit_ipv6_header_len_constant() {
        assert_eq!(IPV6_HEADER, 40);
    }

    // RFC 4303, section 2.7 & RFC 791: Cuts TFC padding from inner IPv4 packet based on Total Length.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_ipv4_tfc_padding_removed() {
        let mut data = [0u8; 40]; // 28 bytes IPv4 packet + 12 bytes TFC padding
        data[0] = 0x45; // Version 4, IHL 5
        data[2] = 0x00;
        data[3] = 28; // Total length = 28

        let opened = Opened {
            next_header: IPV4,
            payload: &data,
        };

        let inner = opened.inner_packet().unwrap();
        assert_eq!(inner.len(), 28);
    }

    // RFC 4303, section 2.7 & RFC 8200: Cuts TFC padding from inner IPv6 packet based on Payload Length.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_ipv6_tfc_padding_removed() {
        let mut data = [0u8; 75]; // 40 header + 20 payload = 60 bytes IPv6 + 15 bytes TFC padding
        data[0] = 0x60; // Version 6
        data[4] = 0x00;
        data[5] = 20; // Payload length = 20

        let opened = Opened {
            next_header: IPV6,
            payload: &data,
        };

        let inner = opened.inner_packet().unwrap();
        assert_eq!(inner.len(), 60);
    }

    // RFC 4303, section 2.7: Payloads that are not IP are returned unchanged.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_non_ip_unchanged() {
        let payload = b"non IP payload";
        let opened = Opened {
            next_header: 17, // UDP
            payload,
        };

        assert_eq!(opened.inner_packet().unwrap(), payload);
    }

    // RFC 791, section 3.1: Inner IPv4 packet with invalid version nibble returns Error::Malformed.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_malformed_ipv4_version_mismatch() {
        let mut data = [0u8; 30];
        data[0] = 0x55; // Invalid IP version (5 instead of 4)
        data[3] = 30;

        let opened = Opened {
            next_header: IPV4,
            payload: &data,
        };

        assert_eq!(opened.inner_packet(), Err(Error::Malformed));
    }

    // RFC 4303, section 2.7: Truncated inner IPv4 packet returns Error::Malformed.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_malformed_ipv4_truncated() {
        let mut data = [0u8; 25];
        data[0] = 0x45;
        data[3] = 50; // Total length announced is 50, but slice is 25

        let opened = Opened {
            next_header: IPV4,
            payload: &data,
        };

        assert_eq!(opened.inner_packet(), Err(Error::Malformed));
    }

    // RFC 4303, section 2.7: Truncated inner IPv6 packet returns Error::Malformed.
    #[test]
    fn rfc4303_2_7_unit_inner_packet_malformed_ipv6_truncated() {
        let mut data = [0u8; 50];
        data[0] = 0x60;
        data[5] = 100; // Payload length announced is 100 (total 140), but slice is 50

        let opened = Opened {
            next_header: IPV6,
            payload: &data,
        };

        assert_eq!(opened.inner_packet(), Err(Error::Malformed));
    }
}
