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
