//! AES-128/256-GCM with a 16 octet ICV for ESP (RFC 4106).

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes128Gcm, Aes256Gcm, Nonce, Tag,
};

use crate::{Error, Header, Transform};

/// Salt taken from the keying material (RFC 4106, section 4).
const SALT_LEN: usize = 4;
/// Explicit IV (RFC 4106, section 3.1).
const IV_LEN: usize = 8;
/// ICV (RFC 4106, section 6).
const ICV_LEN: usize = 16;

/// Cipher for one of the key sizes (RFC 4106, section 8.1).
enum Cipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

/// AES-GCM transform of one direction.
pub(crate) struct Gcm {
    cipher: Cipher,
    salt: [u8; SALT_LEN],
}

impl Gcm {
    /// Keying material is the key, then the salt; `key_bits` is the
    /// negotiated key size (RFC 4106, section 8.1).
    pub(crate) fn new(key_bits: u16, keymat: &[u8]) -> Result<Self, Error> {
        let key_len = match key_bits {
            128 => 16,
            256 => 32,
            _ => return Err(Error::Unsupported),
        };
        if keymat.len() != key_len + SALT_LEN {
            return Err(Error::KeyLength);
        }
        let (key, tail) = keymat.split_at(key_len);
        let cipher = if key_bits == 128 {
            Cipher::Aes128(Aes128Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        } else {
            Cipher::Aes256(Aes256Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?)
        };
        let mut salt = [0; SALT_LEN];
        salt.copy_from_slice(tail);
        Ok(Self { cipher, salt })
    }

    /// Nonce is salt followed by the IV (RFC 4106, section 4).
    fn nonce(&self, iv: &[u8]) -> Result<[u8; SALT_LEN + IV_LEN], Error> {
        if iv.len() != IV_LEN {
            return Err(Error::Malformed);
        }
        let mut nonce = [0; SALT_LEN + IV_LEN];
        nonce[..SALT_LEN].copy_from_slice(&self.salt);
        nonce[SALT_LEN..].copy_from_slice(iv);
        Ok(nonce)
    }
}

/// Additional authenticated data: SPI and the 32 or 64 bit sequence number
/// (RFC 4106, section 5). Returns the buffer and the used length.
fn aad(header: Header) -> ([u8; 12], usize) {
    let mut aad = [0; 12];
    aad[..4].copy_from_slice(&header.spi.to_be_bytes());
    if header.esn {
        aad[4..].copy_from_slice(&header.seq.to_be_bytes());
        (aad, 12)
    } else {
        aad[4..8].copy_from_slice(&(header.seq as u32).to_be_bytes());
        (aad, 8)
    }
}

impl Transform for Gcm {
    fn iv_len(&self) -> usize {
        IV_LEN
    }

    fn icv_len(&self) -> usize {
        ICV_LEN
    }

    // GCM needs no padding of its own; ESP still aligns to 4 octets.
    fn block_len(&self) -> usize {
        1
    }

    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error> {
        if iv.len() != IV_LEN || icv.len() != ICV_LEN {
            return Err(Error::Malformed);
        }
        // The sequence number is a unique IV for one key
        // (RFC 4106, section 3.1).
        iv.copy_from_slice(&header.seq.to_be_bytes());
        let nonce = self.nonce(iv)?;
        let (aad, len) = aad(header);
        let (nonce, aad) = (&Nonce::from(nonce), &aad[..len]);
        let tag = match &self.cipher {
            Cipher::Aes128(c) => c.encrypt_inout_detached(nonce, aad, (&mut data[..]).into()),
            Cipher::Aes256(c) => c.encrypt_inout_detached(nonce, aad, (&mut data[..]).into()),
        }
        .map_err(|_| Error::Malformed)?;
        icv.copy_from_slice(&tag);
        Ok(())
    }

    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        if icv.len() != ICV_LEN {
            return Err(Error::Malformed);
        }
        let nonce = self.nonce(iv)?;
        let (aad, len) = aad(header);
        let (nonce, aad) = (&Nonce::from(nonce), &aad[..len]);
        let tag = Tag::try_from(icv).map_err(|_| Error::Malformed)?;
        match &self.cipher {
            Cipher::Aes128(c) => {
                c.decrypt_inout_detached(nonce, aad, (&mut data[..]).into(), &tag)
            }
            Cipher::Aes256(c) => {
                c.decrypt_inout_detached(nonce, aad, (&mut data[..]).into(), &tag)
            }
        }
        .map_err(|_| Error::Integrity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, Transform};

    const SPI: u32 = 0x1122_3344;
    const SEQ32: u64 = 0x0506_0708;
    const SEQ64: u64 = 0x0102_0304_0506_0708;
    const SALT: [u8; 4] = [0xa1, 0xa2, 0xa3, 0xa4];
    const IV: [u8; 8] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7];
    const PLAIN: [u8; 20] = *b"rfc4106 esp payload!";
    // RFC 4106, section 5, figure 3: SPI, 32-bit sequence number.
    const AAD32: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x05, 0x06, 0x07, 0x08];
    // RFC 4106, section 5, figure 4: SPI, 64-bit extended sequence number.
    const AAD64: [u8; 12] = [0x11, 0x22, 0x33, 0x44, 1, 2, 3, 4, 5, 6, 7, 8];

    fn header(seq: u64, esn: bool) -> Header {
        Header { spi: SPI, seq, esn }
    }

    // RFC 4106, section 8.1: KEYMAT is the AES key followed by the salt.
    fn keymat<const N: usize>() -> [u8; N] {
        let mut km = [0u8; N];
        for (i, b) in km.iter_mut().enumerate() {
            *b = i as u8;
        }
        km[N - 4..].copy_from_slice(&SALT);
        km
    }

    fn gcm(key_bits: u16) -> Gcm {
        match key_bits {
            128 => Gcm::new(128, &keymat::<20>()),
            _ => Gcm::new(256, &keymat::<36>()),
        }
        .unwrap()
    }

    // Independent AES-GCM reference, nonce is salt || IV (section 4).
    fn reference(key_bits: u16, iv: &[u8; 8], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&SALT);
        nonce[4..].copy_from_slice(iv);
        let tag = if key_bits == 128 {
            let km = keymat::<20>();
            Aes128Gcm::new_from_slice(&km[..16])
                .unwrap()
                .encrypt_inout_detached(&Nonce::from(nonce), aad, data.into())
        } else {
            let km = keymat::<36>();
            Aes256Gcm::new_from_slice(&km[..32])
                .unwrap()
                .encrypt_inout_detached(&Nonce::from(nonce), aad, data.into())
        }
        .unwrap();
        let mut icv = [0u8; 16];
        icv.copy_from_slice(&tag);
        icv
    }

    // A valid AES-128 ESN packet built strictly from the RFC.
    fn packet() -> ([u8; 8], [u8; 20], [u8; 16]) {
        let mut data = PLAIN;
        let icv = reference(128, &IV, &AAD64, &mut data);
        (IV, data, icv)
    }

    // RFC 4106, section 3.1, paragraph 1: the IV is eight octets.
    #[test]
    fn rfc4106_p1_s3_1_iv_constant_and_length() {
        assert_eq!(IV_LEN, 8);
        assert_eq!(gcm(128).iv_len(), 8);
    }

    // RFC 4106, section 4, paragraph 3: the salt is four octets.
    #[test]
    fn rfc4106_p3_s4_salt_constant() {
        assert_eq!(SALT_LEN, 4);
    }

    // RFC 4106, section 6, paragraph 1: full 16 octet ICV is mandatory.
    #[test]
    fn rfc4106_p1_s6_icv_constant_and_length() {
        assert_eq!(ICV_LEN, 16);
        assert_eq!(gcm(128).icv_len(), 16);
    }

    // RFC 4106, section 8.1, paragraphs 3 and 5: key first, salt last.
    #[test]
    fn rfc4106_p3_s8_1_keymat_split_and_cipher_choice() {
        let small = gcm(128);
        assert!(matches!(small.cipher, Cipher::Aes128(_)));
        assert_eq!(small.salt, SALT);
        let large = gcm(256);
        assert!(matches!(large.cipher, Cipher::Aes256(_)));
        assert_eq!(large.salt, SALT);
    }

    // RFC 4106, section 8.1, paragraph 2: KEYMAT MUST be key length + 4.
    #[test]
    fn rfc4106_p2_s8_1_wrong_keymat_length_rejected() {
        let km = [0u8; 64];
        for len in [0, 4, 16, 19, 21, 28, 36] {
            assert!(Gcm::new(128, &km[..len]).is_err(), "128: {len}");
        }
        for len in [0, 4, 20, 32, 35, 37] {
            assert!(Gcm::new(256, &km[..len]).is_err(), "256: {len}");
        }
        for len in [0, 20, 24, 27, 29, 36] {
            assert!(Gcm::new(192, &km[..len]).is_err(), "192: {len}");
        }
    }

    // RFC 4106, section 8.4, paragraph 1: only 128, 192 or 256 are valid.
    #[test]
    fn rfc4106_p1_s8_4_invalid_key_length_attribute_rejected() {
        let km = keymat::<20>();
        for bits in [0, 64, 127, 129, 255, 512] {
            assert!(Gcm::new(bits, &km).is_err(), "bits: {bits}");
        }
    }

    // RFC 4106, section 4, figure 2: nonce is salt followed by IV.
    #[test]
    fn rfc4106_p1_s4_nonce_layout() {
        let nonce = gcm(128).nonce(&IV).unwrap();
        assert_eq!(nonce[..4], SALT);
        assert_eq!(nonce[4..], IV);
    }

    // RFC 4106, section 3.1, paragraph 1: other IV lengths are invalid.
    #[test]
    fn rfc4106_p1_s3_1_nonce_rejects_wrong_iv_length() {
        let g = gcm(128);
        let iv = [0u8; 16];
        for len in [0, 4, 7, 9, 12, 16] {
            assert!(g.nonce(&iv[..len]).is_err(), "iv: {len}");
        }
    }

    // RFC 4106, section 5, figure 3.
    #[test]
    fn rfc4106_p1_s5_aad_32_bit_sequence_number() {
        let (buf, len) = aad(header(SEQ32, false));
        assert_eq!(buf[..len], AAD32);
    }

    // RFC 4106, section 5, figure 4.
    #[test]
    fn rfc4106_p1_s5_aad_64_bit_extended_sequence_number() {
        let (buf, len) = aad(header(SEQ64, true));
        assert_eq!(buf[..len], AAD64);
    }

    // RFC 4106, sections 3.2, 4, 5, 6: output matches AES-GCM over the
    // RFC nonce and AAD, whatever IV the encrypter has chosen.
    #[test]
    fn rfc4106_p1_s3_2_seal_matches_reference() {
        for bits in [128u16, 256] {
            for (seq, esn, aad) in [(SEQ32, false, &AAD32[..]), (SEQ64, true, &AAD64[..])] {
                let (mut iv, mut data, mut icv) = ([0u8; 8], PLAIN, [0u8; 16]);
                gcm(bits)
                    .seal(header(seq, esn), &mut iv, &mut data, &mut icv)
                    .unwrap();
                let mut expected = PLAIN;
                let tag = reference(bits, &iv, aad, &mut expected);
                assert_eq!(data, expected, "bits {bits}, esn {esn}");
                assert_eq!(icv, tag, "bits {bits}, esn {esn}");
            }
        }
    }

    // RFC 4106, section 3.1, paragraph 1: the decrypter accepts any IV
    // chosen by the peer, no coordination is required.
    #[test]
    fn rfc4106_p1_s3_1_open_accepts_peer_iv() {
        for bits in [128u16, 256] {
            for (seq, esn, aad) in [(SEQ32, false, &AAD32[..]), (SEQ64, true, &AAD64[..])] {
                let mut data = PLAIN;
                let icv = reference(bits, &IV, aad, &mut data);
                gcm(bits)
                    .open(header(seq, esn), &IV, &mut data, &icv)
                    .unwrap();
                assert_eq!(data, PLAIN, "bits {bits}, esn {esn}");
            }
        }
    }

    // RFC 4106, section 3.1, paragraph 1: the IV MUST NOT repeat.
    #[test]
    fn rfc4106_p1_s3_1_iv_does_not_repeat() {
        let mut g = gcm(128);
        let seqs = [1u64, 2, 3, (1 << 32) | 1, (1 << 32) | 2];
        let mut ivs = [[0u8; 8]; 5];
        for (seq, iv) in seqs.into_iter().zip(ivs.iter_mut()) {
            let (mut data, mut icv) = (PLAIN, [0u8; 16]);
            g.seal(header(seq, true), iv, &mut data, &mut icv).unwrap();
        }
        for i in 0..ivs.len() {
            for j in i + 1..ivs.len() {
                assert_ne!(ivs[i], ivs[j], "packets {i} and {j}");
            }
        }
    }

    // RFC 4106, section 4, paragraph 3: the salt stays constant for the SA.
    #[test]
    fn rfc4106_p3_s4_salt_constant_for_sa_lifetime() {
        let mut g = gcm(128);
        for seq in 1..4 {
            let (mut iv, mut data, mut icv) = ([0u8; 8], PLAIN, [0u8; 16]);
            g.seal(header(seq, false), &mut iv, &mut data, &mut icv)
                .unwrap();
            assert_eq!(g.salt, SALT);
        }
    }

    // RFC 4106, section 3.1 and 6: seal refuses wrong IV or ICV sizes.
    #[test]
    fn rfc4106_p1_s6_seal_rejects_wrong_field_lengths() {
        let mut g = gcm(128);
        let mut buf = [0u8; 32];
        for len in [0, 7, 9] {
            let (mut data, mut icv) = (PLAIN, [0u8; 16]);
            let res = g.seal(header(SEQ32, false), &mut buf[..len], &mut data, &mut icv);
            assert!(res.is_err(), "iv: {len}");
        }
        for len in [0, 4, 10, 15, 17, 32] {
            let (mut iv, mut data) = ([0u8; 8], PLAIN);
            let res = g.seal(header(SEQ32, false), &mut iv, &mut data, &mut buf[..len]);
            assert!(res.is_err(), "icv: {len}");
        }
    }

    // RFC 4106, section 3.1, paragraph 1: open refuses a wrong IV size.
    #[test]
    fn rfc4106_p1_s3_1_open_rejects_wrong_iv_length() {
        let (_, data, icv) = packet();
        let iv = [0u8; 16];
        for len in [0, 7, 9, 16] {
            let mut copy = data;
            let res = gcm(128).open(header(SEQ64, true), &iv[..len], &mut copy, &icv);
            assert!(res.is_err(), "iv: {len}");
        }
    }

    // RFC 4106, section 6 and 8.3: a 16 octet ICV transform refuses
    // zero, truncated and oversized ICVs.
    #[test]
    fn rfc4106_p1_s6_open_rejects_wrong_icv_length() {
        let (iv, data, icv) = packet();
        let mut long = [0u8; 32];
        long[..16].copy_from_slice(&icv);
        for len in [0, 4, 8, 10, 12, 15, 17, 32] {
            let mut copy = data;
            let res = gcm(128).open(header(SEQ64, true), &iv, &mut copy, &long[..len]);
            assert!(res.is_err(), "icv: {len}");
        }
    }

    // RFC 4106, section 6, paragraph 1: the ICV authenticates the packet.
    #[test]
    fn rfc4106_p1_s6_tampered_packet_rejected() {
        let (iv, data, icv) = packet();
        let h = || header(SEQ64, true);

        let mut copy = data;
        assert!(gcm(128).open(h(), &iv, &mut copy, &icv).is_ok());

        let mut bad = data;
        bad[0] ^= 1;
        assert!(gcm(128).open(h(), &iv, &mut bad, &icv).is_err());

        let mut bad = icv;
        bad[15] ^= 1;
        let mut copy = data;
        assert!(gcm(128).open(h(), &iv, &mut copy, &bad).is_err());

        let mut bad = iv;
        bad[7] ^= 1;
        let mut copy = data;
        assert!(gcm(128).open(h(), &bad, &mut copy, &icv).is_err());
    }

    // RFC 4106, section 5, paragraph 1: SPI and (E)SN are authenticated.
    #[test]
    fn rfc4106_p1_s5_modified_header_rejected() {
        let (iv, data, icv) = packet();
        let wrong = [
            Header { spi: SPI ^ 1, seq: SEQ64, esn: true },
            header(SEQ64 ^ 1, true),
            header(SEQ64 ^ (1 << 32), true),
            header(SEQ64, false),
        ];
        for (i, h) in wrong.into_iter().enumerate() {
            let mut copy = data;
            let res = gcm(128).open(h, &iv, &mut copy, &icv);
            assert!(res.is_err(), "header {i}");
        }
    }

    // RFC 4106, section 8.1: a different key or salt cannot open.
    #[test]
    fn rfc4106_p3_s8_1_wrong_key_or_salt_rejected() {
        let (iv, data, icv) = packet();
        for pos in [0, 19] {
            let mut km = keymat::<20>();
            km[pos] ^= 1;
            let mut g = Gcm::new(128, &km).unwrap();
            let mut copy = data;
            let res = g.open(header(SEQ64, true), &iv, &mut copy, &icv);
            assert!(res.is_err(), "keymat octet {pos}");
        }
    }
}
