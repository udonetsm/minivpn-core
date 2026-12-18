#[path = "../src/hash.rs"]
mod hash;

use hash::sha1;

// RFC 3174, Section 7: SHA-1 Test Case 1 with input "abc".
// Expected digest: A9993E36 4706816A BA3E2571 7850C26C 9CD0D89D
#[test]
fn rfc3174_section_7_test_case_1_abc() {
    let input = b"abc";
    let expected = [
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
        0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
        0x9c, 0xd0, 0xd8, 0x9d,
    ];
    let result = sha1(&[input]);
    assert_eq!(result, expected);
}

// RFC 3174, Section 7: SHA-1 Test Case 2 with 56-octet input "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".
// Expected digest: 84983E44 1C3BD26E BAAE4AA1 F95129E5 E54670F1
#[test]
fn rfc3174_section_7_test_case_2_56_bytes() {
    let input = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let expected = [
        0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e,
        0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5,
        0xe5, 0x46, 0x70, 0xf1,
    ];
    let result = sha1(&[input]);
    assert_eq!(result, expected);
}

// RFC 3174, Section 7: SHA-1 hash of an empty message (0 octets).
// Expected digest: DA39A3EE 5E6B4B0D 3255BFEF 95601890 AFD80709
#[test]
fn rfc3174_section_7_test_case_empty_message() {
    let expected = [
        0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d,
        0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
        0xaf, 0xd8, 0x07, 0x09,
    ];
    assert_eq!(sha1(&[]), expected);
    assert_eq!(sha1(&[b""]), expected);
}

// RFC 3174, Section 4 & RFC 7296, Section 2.23: SHA-1 over multiple concatenated payload parts yields identical hash to single slice.
#[test]
fn rfc3174_section_4_concatenation_multi_part_equivalence() {
    let full = sha1(&[b"abc"]);
    let split_three = sha1(&[b"a", b"b", b"c"]);
    let split_two = sha1(&[b"ab", b"c"]);
    assert_eq!(full, split_three);
    assert_eq!(full, split_two);
}

// RFC 3174, Section 4: SHA-1 with empty slices interspersed produces identical result to non-empty slices.
#[test]
fn rfc3174_section_4_concatenation_empty_parts_equivalence() {
    let expected = sha1(&[b"abc"]);
    let with_empty = sha1(&[b"", b"a", b"", b"bc", b""]);
    assert_eq!(with_empty, expected);
}

// RFC 3174, Section 4: SHA-1 hash sensitivity to a single bit modification (avalanche effect).
#[test]
fn rfc3174_section_4_hash_bit_sensitivity() {
    let hash1 = sha1(&[b"abc"]);
    let hash2 = sha1(&[b"abd"]);
    assert_ne!(hash1, hash2);
}

// RFC 3174, Section 4: SHA-1 hash sensitivity to part ordering.
#[test]
fn rfc3174_section_4_hash_ordering_sensitivity() {
    let hash_ab = sha1(&[b"a", b"b"]);
    let hash_ba = sha1(&[b"b", b"a"]);
    assert_ne!(hash_ab, hash_ba);
}

// RFC 7296, Section 2.23: SHA-1 of concatenated SPI_i, SPI_r, IP address, and Port for NAT detection hash.
#[test]
fn rfc7296_section_2_23_sha1_nat_detection_payload_parts() {
    let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
    let spi_r = [8, 7, 6, 5, 4, 3, 2, 1];
    let address = [192, 0, 2, 1];
    let port_be = 4500u16.to_be_bytes();

    let hash_parts = sha1(&[&spi_i, &spi_r, &address, &port_be]);

    let mut combined = Vec::new();
    combined.extend_from_slice(&spi_i);
    combined.extend_from_slice(&spi_r);
    combined.extend_from_slice(&address);
    combined.extend_from_slice(&port_be);
    let hash_single = sha1(&[&combined]);

    assert_eq!(hash_parts, hash_single);
    assert_eq!(hash_parts.len(), 20);
}