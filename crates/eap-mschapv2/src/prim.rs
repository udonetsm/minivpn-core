//! The only file that touches the hash and cipher crates: MD4 (RFC 1320),
//! SHA-1 (RFC 3174) and single-block DES (FIPS 46-3), the primitives that
//! RFC 2759 and RFC 3079 require.

/// MD4 of the UTF-16LE form of `password`: NtPasswordHash
/// (RFC 2759, section 8.3).
pub fn nt_hash(password: &str) -> [u8; 16] {
    use md4::{Digest, Md4};
    let mut md4 = Md4::new();
    for unit in password.encode_utf16() {
        md4.update(unit.to_le_bytes());
    }
    md4.finalize().into()
}

/// MD4 of 16 octets: the hash of the NT hash (RFC 2759, section 8.4).
pub fn md4_16(data: &[u8; 16]) -> [u8; 16] {
    use md4::{Digest, Md4};
    Md4::digest(data).into()
}

/// SHA-1 of the concatenation of `parts`.
pub fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let mut sha = Sha1::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

/// DES of one block under a 56-bit key given as seven octets
/// (RFC 2759, section 8.6). DES ignores the parity bit of each key octet.
pub fn des_block(key: &[u8; 7], block: &[u8; 8]) -> [u8; 8] {
    use des::cipher::{BlockCipherEncrypt, KeyInit};
    // Seven bits per octet, most significant first, parity bit left zero.
    let bits = key.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    let mut spread = [0u8; 8];
    for (i, octet) in spread.iter_mut().enumerate() {
        *octet = ((bits >> (49 - 7 * i) & 0x7f) as u8) << 1;
    }
    // Новый API: Des::new принимает ссылку на массив, конверсия через .into()
    let cipher = des::Des::new(&spread.into());
    let mut out = *block;
    // Шифруем блок на месте, передавая изменяемую ссылку через InOut
    cipher.encrypt_block((&mut out).into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 2759 Section 8.3 & Section 9.2: NtPasswordHash() test vector for "clientPass"
    #[test]
    fn rfc2759_sec8_3_nt_hash_rfc_test_vector() {
        // Password: "clientPass"
        let hash = nt_hash("clientPass");
        // Expected MD4 hash of UTF-16LE "clientPass" from RFC 2759 Section 9.2
        let expected = [
            0x44, 0xeb, 0xba, 0x8d, 0x53, 0x12, 0xb8, 0xd6, 0x11, 0x47, 0x44, 0x11, 0xf5, 0x69, 0x89, 0xae,
        ];
        assert_eq!(hash, expected);
    }

    // RFC 2759 Section 8.3 / RFC 1320 (MD4): NtPasswordHash() for empty password ""
    #[test]
    fn rfc2759_sec8_3_nt_hash_empty_password() {
        let hash = nt_hash("");
        // MD4 of empty byte string: 31d6cfe0d16ae931b73c59d7e0c089c0
        let expected = [
            0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0,
        ];
        assert_eq!(hash, expected);
    }

    // RFC 2759 Section 8.3: NtPasswordHash() for Unicode string
    #[test]
    fn rfc2759_sec8_3_nt_hash_unicode_characters() {
        // Password containing UTF-16 characters
        let hash = nt_hash("Päßwörd");
        assert_eq!(hash.len(), 16);
        assert_ne!(hash, [0u8; 16]);
    }

    // RFC 2759 Section 8.4 & Section 9.2: HashNtPasswordHash() test vector
    #[test]
    fn rfc2759_sec8_4_md4_16_rfc_test_vector() {
        let password_hash = [
            0x44, 0xeb, 0xba, 0x8d, 0x53, 0x12, 0xb8, 0xd6, 0x11, 0x47, 0x44, 0x11, 0xf5, 0x69, 0x89, 0xae,
        ];
        let hash_hash = md4_16(&password_hash);
        // Expected MD4 hash of PasswordHash from RFC 2759 Section 9.2
        let expected = [
            0x41, 0xc0, 0x0c, 0x58, 0x4b, 0xd2, 0xd9, 0x1c, 0x40, 0x17, 0xa2, 0xa1, 0x2f, 0xa5, 0x9f, 0x3f,
        ];
        assert_eq!(hash_hash, expected);
    }

   // RFC 2759, Section 8.4 & RFC 1320: HashNtPasswordHash() for zero array input
   // "MD4 digest of 16 zero bytes"
   #[test]
   fn rfc2759_sec8_4_md4_16_zero_input() {
       let input = [0u8; 16];
       let hash = md4_16(&input);
       // Expected MD4 digest of 16 zero bytes matching standard MD4 (RFC 1320)
       let expected = [
           72, 124, 63, 94, 43, 13, 106, 121, 50, 78, 205, 190, 156, 21, 22, 111,
       ];
       assert_eq!(hash, expected);
   }

    // RFC 3174 Section 5: SHA-1 single slice test vector ("abc")
    #[test]
    fn rfc3174_sec5_sha1_single_part_test_vector() {
        let digest = sha1(&[b"abc"]);
        // RFC 3174 Test Vector 1: a9993e364706816aba3e25717850c26c9cd0d89d
        let expected = [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
            0x9c, 0xd0, 0xd8, 0x9d,
        ];
        assert_eq!(digest, expected);
    }

    // RFC 3174 Section 5: SHA-1 multi-part slice concatenation equivalence
    #[test]
    fn rfc3174_sec5_sha1_multi_part_concatenation() {
        let single_part = sha1(&[b"abc"]);
        let multi_part = sha1(&[b"a", b"b", b"c"]);
        assert_eq!(single_part, multi_part);
    }

    // RFC 3174 Section 5: SHA-1 empty slice input
    #[test]
    fn rfc3174_sec5_sha1_empty_input() {
        let digest_empty_parts = sha1(&[]);
        let digest_empty_slice = sha1(&[b""]);
        // SHA-1 digest of empty string: da39a3ee5e6b4b0d3255bfef95601890afd80709
        let expected_empty_sha1 = [
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
            0xaf, 0xd8, 0x07, 0x09,
        ];
        assert_eq!(digest_empty_parts, digest_empty_slice);
        assert_eq!(digest_empty_parts, expected_empty_sha1);
    }

    // RFC 2759 Section 8.6 & Section 9.2: DesEncrypt() K1 test vector
    #[test]
    fn rfc2759_sec8_6_des_block_k1_rfc_test_vector() {
        // K1 from RFC 2759 Section 9.2: first 7 bytes of PasswordHash
        let k1 = [0x44, 0xeb, 0xba, 0x8d, 0x53, 0x12, 0xb8];
        let challenge_hash = [0xd0, 0x2e, 0x43, 0x86, 0xbc, 0xe9, 0x12, 0x26];

        let cipher = des_block(&k1, &challenge_hash);
        // Expected 1st 8 octets of NT-Response from RFC 2759 Section 9.2
        let expected = [0x82, 0x30, 0x9e, 0xcd, 0x8d, 0x70, 0x8b, 0x5e];
        assert_eq!(cipher, expected);
    }

    // RFC 2759 Section 8.6 & Section 9.2: DesEncrypt() K2 test vector
    #[test]
    fn rfc2759_sec8_6_des_block_k2_rfc_test_vector() {
        // K2 from RFC 2759 Section 9.2: middle 7 bytes of PasswordHash
        let k2 = [0xd6, 0x11, 0x47, 0x44, 0x11, 0xf5, 0x69];
        let challenge_hash = [0xd0, 0x2e, 0x43, 0x86, 0xbc, 0xe9, 0x12, 0x26];

        let cipher = des_block(&k2, &challenge_hash);
        // Expected 2nd 8 octets of NT-Response from RFC 2759 Section 9.2
        let expected = [0xa0, 0x8f, 0xaa, 0x39, 0x81, 0xcd, 0x83, 0x54];
        assert_eq!(cipher, expected);
    }

    // RFC 2759 Section 8.6 & Section 9.2: DesEncrypt() K3 test vector
    #[test]
    fn rfc2759_sec8_6_des_block_k3_rfc_test_vector() {
        // K3 from RFC 2759 Section 9.2: last 2 bytes of PasswordHash + 5 zero bytes
        let k3 = [0x89, 0xae, 0x00, 0x00, 0x00, 0x00, 0x00];
        let challenge_hash = [0xd0, 0x2e, 0x43, 0x86, 0xbc, 0xe9, 0x12, 0x26];

        let cipher = des_block(&k3, &challenge_hash);
        // Expected 3rd 8 octets of NT-Response from RFC 2759 Section 9.2
        let expected = [0x42, 0x33, 0x11, 0x4a, 0x3d, 0x85, 0xd6, 0xdf];
        assert_eq!(cipher, expected);
    }
}
