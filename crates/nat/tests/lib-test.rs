use nat::{classify, detection_hash, same, wrap_ike, Datagram, Error, KEEPALIVE, PORT_IKE, PORT_NAT};

// RFC 7296, Section 2.23: UDP port 500 is used for IKE without encapsulation.
#[test]
fn rfc7296_section_2_23_port_ike_constant() {
    assert_eq!(PORT_IKE, 500);
}

// RFC 7296, Section 2.23 & RFC 3948, Section 2.1: UDP port 4500 is reserved for UDP-encapsulated ESP and IKE.
#[test]
fn rfc7296_section_2_23_port_nat_constant() {
    assert_eq!(PORT_NAT, 4500);
}

// RFC 3948, Section 2.1: Source and Destination Port MUST be the same as that used by IKE traffic (port 4500).
#[test]
fn rfc3948_section_2_1_port_nat_constant() {
    assert_eq!(PORT_NAT, 4500);
}

// RFC 3948, Section 2.3 & Section 4: NAT-keepalive packet format sender MUST use a one-octet-long payload with the value 0xFF.
#[test]
fn rfc3948_section_2_3_keepalive_constant() {
    assert_eq!(KEEPALIVE, [0xff]);
}

// RFC 3948, Section 2.3: NAT-keepalive packet format is a single octet with value 0xFF.
#[test]
fn rfc3948_section_2_3_classify_keepalive() {
    let datagram = [0xff];
    assert_eq!(classify(&datagram), Ok(Datagram::Keepalive));
}

// RFC 3948, Section 2.2 & RFC 7296, Section 3.1: IKE datagrams on port 4500 are prepended with a Non-ESP Marker (4 zero-valued octets).
#[test]
fn rfc3948_section_2_2_classify_ike_with_non_esp_marker() {
    let ike_msg = [0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04];
    assert_eq!(classify(&ike_msg), Ok(Datagram::Ike(&[0x01, 0x02, 0x03, 0x04])));
}

// RFC 3948, Section 2.1 & Section 2.2: ESP datagrams on port 4500 start with a non-zero 32-bit SPI field.
#[test]
fn rfc3948_section_2_1_classify_esp_packet() {
    let esp_packet = [0x12, 0x34, 0x56, 0x78, 0xaa, 0xbb, 0xcc, 0xdd];
    assert_eq!(classify(&esp_packet), Ok(Datagram::Esp(&esp_packet)));
}

// RFC 4303, Section 2.1 & RFC 3948, Section 2.1: Valid ESP packet with non-zero SPI and larger payload.
#[test]
fn rfc4303_section_2_1_classify_esp_large_payload() {
    let mut esp_packet = [0u8; 128];
    esp_packet[0..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    assert_eq!(classify(&esp_packet), Ok(Datagram::Esp(&esp_packet)));
}

// RFC 3948, Section 2.2: Datagram shorter than minimum requirements (empty) returns Malformed error.
#[test]
fn rfc3948_section_2_2_classify_empty_datagram() {
    let empty: [u8; 0] = [];
    assert_eq!(classify(&empty), Err(Error::Malformed));
}

// RFC 3948, Section 2.2: Single octet non-0xFF datagram is too short to be IKE or ESP and returns Malformed error.
#[test]
fn rfc3948_section_2_2_classify_short_datagram_one_byte() {
    let short = [0x00];
    assert_eq!(classify(&short), Err(Error::Malformed));
}

// RFC 3948, Section 2.2: Two octets datagram is too short to be IKE or ESP and returns Malformed error.
#[test]
fn rfc3948_section_2_2_classify_short_datagram_two_bytes() {
    let short = [0x00, 0x00];
    assert_eq!(classify(&short), Err(Error::Malformed));
}

// RFC 3948, Section 2.2: Three octets datagram is too short to be IKE or ESP and returns Malformed error.
#[test]
fn rfc3948_section_2_2_classify_short_datagram_three_bytes() {
    let short = [0x01, 0x02, 0x03];
    assert_eq!(classify(&short), Err(Error::Malformed));
}

// RFC 7296, Section 3.1 & RFC 3948, Section 2.2: wrap_ike prepends a 4-octet Non-ESP Marker (0x00000000) to the IKE payload.
#[test]
fn rfc7296_section_3_1_wrap_ike_exact_buffer_size() {
    let message = [0x10, 0x20, 0x30];
    let mut out = [0u8; 7];
    let len = wrap_ike(&message, &mut out).expect("Output buffer is exactly sized");
    assert_eq!(len, 7);
    assert_eq!(&out[..4], &[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(&out[4..], &[0x10, 0x20, 0x30]);
}

// RFC 7296, Section 3.1 & RFC 3948, Section 2.2: wrap_ike writes into a larger buffer without modifying trailing bytes.
#[test]
fn rfc7296_section_3_1_wrap_ike_larger_buffer_size() {
    let message = [0xaa, 0xbb];
    let mut out = [0xffu8; 10];
    let len = wrap_ike(&message, &mut out).expect("Output buffer is larger");
    assert_eq!(len, 6);
    assert_eq!(&out[..4], &[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(&out[4..6], &[0xaa, 0xbb]);
    assert_eq!(&out[6..], &[0xff, 0xff, 0xff, 0xff]);
}

// RFC 7296, Section 3.1: wrap_ike with an empty IKE message writes only the 4-octet Non-ESP Marker.
#[test]
fn rfc7296_section_3_1_wrap_ike_empty_payload() {
    let message: [u8; 0] = [];
    let mut out = [0xffu8; 4];
    let len = wrap_ike(&message, &mut out).expect("Output buffer is 4 bytes");
    assert_eq!(len, 4);
    assert_eq!(&out, &[0x00, 0x00, 0x00, 0x00]);
}

// RFC 7296, Section 3.1: wrap_ike returns BufferTooSmall error when buffer size is less than 4-octet Non-ESP Marker.
#[test]
fn rfc7296_section_3_1_wrap_ike_buffer_smaller_than_marker() {
    let message = [0x01];
    let mut out = [0u8; 3];
    assert_eq!(wrap_ike(&message, &mut out), Err(Error::BufferTooSmall));
}

// RFC 7296, Section 3.1: wrap_ike returns BufferTooSmall error when buffer size cannot fit marker + payload.
#[test]
fn rfc7296_section_3_1_wrap_ike_insufficient_buffer() {
    let message = [0x01, 0x02, 0x03, 0x04];
    let mut out = [0u8; 6];
    assert_eq!(wrap_ike(&message, &mut out), Err(Error::BufferTooSmall));
}

// RFC 7296, Section 2.23: NAT detection hash calculation for IPv4 address is SHA-1 of SPI_i | SPI_r | IP | Port.
#[test]
fn rfc7296_section_2_23_detection_hash_ipv4() {
    let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
    let spi_r = [8, 7, 6, 5, 4, 3, 2, 1];
    let address = [192, 0, 2, 1];
    let port = 4500;
    let hash = detection_hash(&spi_i, &spi_r, &address, port);
    assert_eq!(hash.len(), 20);
}

// RFC 7296, Section 2.23: NAT detection hash calculation for IPv6 address (16 octets).
#[test]
fn rfc7296_section_2_23_detection_hash_ipv6() {
    let spi_i = [0x11; 8];
    let spi_r = [0x22; 8];
    let address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let port = 4500;
    let hash = detection_hash(&spi_i, &spi_r, &address, port);
    assert_eq!(hash.len(), 20);
}

// RFC 7296, Section 2.23: NAT detection hash function is deterministic.
#[test]
fn rfc7296_section_2_23_detection_hash_deterministic() {
    let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
    let spi_r = [8, 7, 6, 5, 4, 3, 2, 1];
    let address = [192, 0, 2, 1];
    let port = 4500;
    let hash1 = detection_hash(&spi_i, &spi_r, &address, port);
    let hash2 = detection_hash(&spi_i, &spi_r, &address, port);
    assert_eq!(hash1, hash2);
}

// RFC 7296, Section 2.23: Changing port or SPIs produces a different SHA-1 detection hash.
#[test]
fn rfc7296_section_2_23_detection_hash_sensitivity() {
    let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
    let spi_r = [8, 7, 6, 5, 4, 3, 2, 1];
    let address = [192, 0, 2, 1];
    let hash_port_4500 = detection_hash(&spi_i, &spi_r, &address, 4500);
    let hash_port_500 = detection_hash(&spi_i, &spi_r, &address, 500);
    assert_ne!(hash_port_4500, hash_port_500);
}

// RFC 7296, Section 2.23: same returns true when computed hash equals received payload slice.
#[test]
fn rfc7296_section_2_23_same_matching_hashes() {
    let spi_i = [1; 8];
    let spi_r = [2; 8];
    let address = [10, 0, 0, 1];
    let computed = detection_hash(&spi_i, &spi_r, &address, 4500);
    assert!(same(&computed, &computed));
}

// RFC 7296, Section 2.23: same returns false when received payload slice differs from computed hash.
#[test]
fn rfc7296_section_2_23_same_mismatching_hashes() {
    let spi_i = [1; 8];
    let spi_r = [2; 8];
    let address = [10, 0, 0, 1];
    let computed = detection_hash(&spi_i, &spi_r, &address, 4500);
    let mut mismatched = computed;
    mismatched[0] ^= 0xff;
    assert!(!same(&computed, &mismatched));
}

// RFC 7296, Section 2.23: same returns false when received payload slice length is not 20 octets.
#[test]
fn rfc7296_section_2_23_same_invalid_received_length() {
    let spi_i = [1; 8];
    let spi_r = [2; 8];
    let address = [10, 0, 0, 1];
    let computed = detection_hash(&spi_i, &spi_r, &address, 4500);
    assert!(!same(&computed, &computed[..19]));
    assert!(!same(&computed, &[]));
}