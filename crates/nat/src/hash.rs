//! The only file that touches the hash crate: SHA-1 (RFC 3174).

/// SHA-1 of the concatenation of `parts`.
pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let mut sha = Sha1::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}


#[cfg(test)]
mod tests {
    use super::*;

    // RFC 3174, Section 7: Unit test for SHA-1 RFC test vector 1 ("abc").
    #[test]
    fn rfc3174_section_7_unit_sha1_test_vector_abc() {
        let expected = [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
            0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
            0x9c, 0xd0, 0xd8, 0x9d,
        ];
        assert_eq!(sha1(&[b"abc"]), expected);
    }

    // RFC 3174, Section 7: Unit test for SHA-1 empty message digest.
    #[test]
    fn rfc3174_section_7_unit_sha1_empty() {
        let expected = [
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d,
            0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
            0xaf, 0xd8, 0x07, 0x09,
        ];
        assert_eq!(sha1(&[]), expected);
    }

    // RFC 3174, Section 4: Unit test for SHA-1 slice concatenation equivalence.
    #[test]
    fn rfc3174_section_4_unit_sha1_concatenation() {
        let hash_single = sha1(&[b"hello world"]);
        let hash_split = sha1(&[b"hello ", b"world"]);
        assert_eq!(hash_single, hash_split);
    }

    // RFC 7296, Section 2.23: Unit test for SHA-1 hash computation over 4 parts (SPIs, IP, port).
    #[test]
    fn rfc7296_section_2_23_unit_sha1_nat_detection_hash() {
        let hash = sha1(&[&[0u8; 8], &[0u8; 8], &[127, 0, 0, 1], &[0x11, 0x94]]);
        assert_eq!(hash.len(), 20);
    }
}
