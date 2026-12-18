//! AES-GCM in ESP through the public API (RFC 4106).
#![cfg(feature = "aes-gcm")]

use std::collections::HashSet;

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes128Gcm, Nonce, Tag,
};
use esp::{sequence, Error, Header, Inbound, Open, Outbound, Seal, KEYMAT_LEN, Transform};

const SPI: u32 = 0x1122_3344;
const IV: usize = 8;
const ICV: usize = 4;

const NEXT_HEADER: u8 = 17;
// 18 octets: with Pad Length and Next Header no padding is needed.
const PAYLOAD: &[u8; 18] = b"rfc4106 esp packet";
// RFC 4106, section 8.1: 16 octet AES key followed by 4 octet salt.
const KEYMAT: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0xa1, 0xa2, 0xa3, 0xa4,
];

// Keeps data in clear text and protects it with an FNV-1a tag.
struct Clear {
    block: usize,
}

fn tag(header: Header, iv: &[u8], data: &[u8]) -> [u8; ICV] {
    let spi = header.spi.to_be_bytes();
    let seq = header.seq.to_be_bytes();
    let esn = [u8::from(header.esn)];
    let mut hash = 0x811c_9dc5u32;
    for &b in spi.iter().chain(&seq).chain(&esn).chain(iv).chain(data) {
        hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    hash.to_be_bytes()
}

impl Transform for Clear {
    fn iv_len(&self) -> usize {
        IV
    }
    fn icv_len(&self) -> usize {
        ICV
    }
    fn block_len(&self) -> usize {
        self.block
    }
    fn seal(
        &mut self,
        header: Header,
        iv: &mut [u8],
        data: &mut [u8],
        icv: &mut [u8],
    ) -> Result<(), Error> {
        iv.fill(0x5a);
        icv.copy_from_slice(&tag(header, iv, data));
        Ok(())
    }
    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        if tag(header, iv, data) != icv {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

fn tx(block: usize) -> Outbound<Clear> {
    Outbound::new(SPI, false, Clear { block }).unwrap()
}

fn rx() -> Inbound<Clear> {
    Inbound::new(SPI, false, Clear { block: 1 }).unwrap()
}

fn build(tx: &mut Outbound<Clear>, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(next_header, payload, &mut packet).unwrap();
    assert_eq!(len, packet.len());
    packet
}

fn stream(count: usize) -> Vec<Vec<u8>> {
    let mut tx = tx(1);
    (0..count).map(|_| build(&mut tx, 17, b"data")).collect()
}

/// Packet with a hand made plaintext and a valid ICV.
fn raw(plain: &[u8]) -> Vec<u8> {
    let iv = [0x5a; IV];
    let header = Header { spi: SPI, seq: 1, esn: false };
    let mut packet = SPI.to_be_bytes().to_vec();
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&iv);
    packet.extend_from_slice(plain);
    packet.extend_from_slice(&tag(header, &iv, plain));
    packet
}

fn accept(rx: &mut Inbound<Clear>, packet: &[u8]) -> Result<(), Error> {
    rx.open(&mut packet.to_vec()).map(|_| ())
}

// RFC 4106, section 4: nonce is salt followed by the IV.
fn nonce(iv: &[u8]) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&KEYMAT[16..]);
    nonce[4..].copy_from_slice(iv);
    nonce
}

fn cipher() -> Aes128Gcm {
    Aes128Gcm::new_from_slice(&KEYMAT[..16]).unwrap()
}

fn seal(tx_payload: &[u8], count: usize) -> Vec<Vec<u8>> {
    let mut tx = Outbound::aes128gcm(SPI, &KEYMAT).unwrap();
    (0..count)
        .map(|_| {
            let mut packet = vec![0; tx.packet_len(tx_payload.len()).unwrap()];
            let len = tx.seal(NEXT_HEADER, tx_payload, &mut packet).unwrap();
            packet.truncate(len);
            packet
        })
        .collect()
}

fn rejected(keymat: &[u8; 20], packet: &mut [u8]) -> bool {
    let mut rx = Inbound::aes128gcm(SPI, keymat).unwrap();
    rx.open(packet).is_err()
}

// RFC 4106, section 8.1: KEYMAT for a 128 bit key is 20 octets.
#[test]
fn rfc4106_8_1_keymat_len_is_20() {
    assert_eq!(KEYMAT_LEN, 20);
}

// RFC 4106, section 7: IV (8) and ICV (16) plus 10-13 octets of ESP fields.
#[test]
fn rfc4106_7_packet_expansion() {
    let tx = Outbound::aes128gcm(SPI, &KEYMAT).unwrap();
    for n in 1..=64 {
        let expansion = tx.packet_len(n).unwrap() - n;
        assert!((34..=37).contains(&expansion), "payload {n}: {expansion}");
    }
}

// RFC 4106, sections 3, 3.2, 4, 5, 6: an independent AES-GCM decrypts the
// packet; plaintext is payload, padding, Pad Length, Next Header.
#[test]
fn rfc4106_3_2_outbound_packet_matches_format() {
    for n in 1..=8 {
        let payload = &PAYLOAD[..n];
        let packet = seal(payload, 1).remove(0);

        let (header, rest) = packet.split_at(8);
        let (iv, rest) = rest.split_at(8);
        let (ciphertext, icv) = rest.split_at(rest.len() - 16);
        assert_eq!(header[..4], SPI.to_be_bytes());

        let mut plain = ciphertext.to_vec();
        cipher()
            .decrypt_inout_detached(
                &Nonce::from(nonce(iv)),
                header,
                plain.as_mut_slice().into(),
                &Tag::try_from(icv).unwrap(),
            )
            .unwrap();

        let pad_len = usize::from(plain[plain.len() - 2]);
        assert!(pad_len < 4, "payload {n}: padding {pad_len}");
        assert_eq!(plain.len(), n + pad_len + 2);
        assert_eq!(&plain[..n], payload);
        assert_eq!(plain[plain.len() - 1], NEXT_HEADER);
    }
}

// RFC 4106, section 3.1: the receiver accepts any IV chosen by the peer.
#[test]
fn rfc4106_3_1_inbound_accepts_peer_packet() {
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&SPI.to_be_bytes());
    header[4..].copy_from_slice(&1u32.to_be_bytes());
    let iv = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7];

    let mut data = PAYLOAD.to_vec();
    data.extend_from_slice(&[0, NEXT_HEADER]);
    let icv = cipher()
        .encrypt_inout_detached(&Nonce::from(nonce(&iv)), &header, data.as_mut_slice().into())
        .unwrap();

    let mut packet = [&header[..], &iv, &data, &icv].concat();
    let mut rx = Inbound::aes128gcm(SPI, &KEYMAT).unwrap();
    let opened = rx.open(&mut packet).unwrap().unwrap();
    assert_eq!(opened.next_header, NEXT_HEADER);
    assert_eq!(opened.payload, PAYLOAD);
}

// RFC 4106, section 3.1: the IV MUST NOT repeat for a given key.
#[test]
fn rfc4106_3_1_iv_unique_per_packet() {
    let mut seen = HashSet::new();
    for (i, packet) in seal(PAYLOAD, 1000).iter().enumerate() {
        assert!(seen.insert(packet[8..16].to_vec()), "repeated IV, packet {i}");
    }
}

// RFC 4106, sections 4, 5, 6: a change of any octet is detected.
#[test]
fn rfc4106_6_tampered_packet_rejected() {
    let packet = seal(PAYLOAD, 1).remove(0);
    for i in 0..packet.len() {
        let mut bad = packet.clone();
        bad[i] ^= 1;
        assert!(rejected(&KEYMAT, &mut bad), "octet {i}");
    }
}

// RFC 4106, section 6: the 16 octet ICV must not be truncated.
#[test]
fn rfc4106_6_truncated_icv_rejected() {
    let packet = seal(PAYLOAD, 1).remove(0);
    for cut in [4, 8, 16] {
        let mut bad = packet[..packet.len() - cut].to_vec();
        assert!(rejected(&KEYMAT, &mut bad), "cut {cut}");
    }
}

// RFC 4106, section 8.1: a different key or salt cannot open the packet.
#[test]
fn rfc4106_8_1_wrong_key_or_salt_rejected() {
    let packet = seal(PAYLOAD, 1).remove(0);
    for pos in [0, 19] {
        let mut keymat = KEYMAT;
        keymat[pos] ^= 1;
        assert!(rejected(&keymat, &mut packet.clone()), "keymat octet {pos}");
    }
}


// RFC 4303, section 2.1: SPI zero MUST NOT be sent on the wire.
#[test]
fn rfc4303_2_1_zero_spi_rejected() {
    assert!(Outbound::new(0, false, Clear { block: 1 }).is_err());
    assert!(Inbound::new(0, false, Clear { block: 1 }).is_err());
}

// RFC 4303, section 2.1: the SPI binds a packet to its SA.
#[test]
fn rfc4303_2_1_foreign_spi_rejected() {
    let packet = build(&mut tx(1), 17, b"data");
    let mut other = Inbound::new(SPI + 1, false, Clear { block: 1 }).unwrap();
    assert_eq!(accept(&mut other, &packet), Err(Error::Spi));
}

// RFC 4303, sections 2.2 and 3.3.3: the first number is 1, then plus one.
#[test]
fn rfc4303_3_3_3_sequence_starts_at_one() {
    for (i, packet) in stream(5).iter().enumerate() {
        assert_eq!(packet[..4], SPI.to_be_bytes());
        assert_eq!(packet[4..8], (i as u32 + 1).to_be_bytes());
    }
}

// RFC 4303, sections 2.4, 2.5, 2.6: alignment and default padding.
#[test]
fn rfc4303_2_4_trailer_layout() {
    for block in [1, 16] {
        for n in 1..40 {
            let payload = vec![0xcc; n];
            let packet = build(&mut tx(block), 17, &payload);
            let body = &packet[8 + IV..packet.len() - ICV];
            assert_eq!(body.len() % block, 0, "block {block}, payload {n}");
            assert_eq!(body.len() % 4, 0, "block {block}, payload {n}");
            let pad = usize::from(body[body.len() - 2]);
            assert_eq!(body.len(), n + pad + 2);
            assert_eq!(body[..n], payload[..]);
            for (i, &b) in body[n..n + pad].iter().enumerate() {
                assert_eq!(usize::from(b), i + 1);
            }
            assert_eq!(body[body.len() - 1], 17);
        }
    }
}

// RFC 4303, section 2: a packet cannot be built in a short buffer.
#[test]
fn rfc4303_2_short_output_buffer_rejected() {
    let mut tx = tx(1);
    let len = tx.packet_len(4).unwrap();
    let mut packet = vec![0; len - 1];
    assert!(tx.seal(17, b"data", &mut packet).is_err());
}

// RFC 4303, section 2: truncated packets are rejected.
#[test]
fn rfc4303_2_truncated_packet_rejected() {
    let packet = build(&mut tx(1), 17, b"data");
    for len in 0..packet.len() {
        assert!(accept(&mut rx(), &packet[..len]).is_err(), "len {len}");
    }
}

// RFC 4303, section 3.4.4.2: payload and Next Header are restored.
#[test]
fn rfc4303_3_4_4_2_roundtrip() {
    let mut packet = build(&mut tx(1), 17, b"payload");
    let mut rx = rx();
    let opened = rx.open(&mut packet).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, b"payload");
}

// RFC 4303, section 2.4: up to 255 padding octets MUST be consumed.
#[test]
fn rfc4303_2_4_maximum_padding_accepted() {
    let mut plain = b"abc".to_vec();
    plain.extend(1..=255u8);
    plain.extend_from_slice(&[255, 17]);
    let mut packet = raw(&plain);
    let mut rx = rx();
    let opened = rx.open(&mut packet).unwrap().unwrap();
    assert_eq!(opened.payload, b"abc");
}

// RFC 4303, section 2.4: the receiver SHOULD inspect default padding.
#[test]
fn rfc4303_2_4_wrong_padding_rejected() {
    let good = raw(&[97, 98, 99, 100, 1, 2, 2, 17]);
    assert!(accept(&mut rx(), &good).is_ok());
    let bad = raw(&[97, 98, 99, 100, 9, 9, 2, 17]);
    assert!(accept(&mut rx(), &bad).is_err());
}

// RFC 4303, section 2.5: Pad Length cannot exceed the data.
#[test]
fn rfc4303_2_5_pad_length_beyond_data_rejected() {
    assert!(accept(&mut rx(), &raw(&[1, 2, 200, 17])).is_err());
}

// RFC 4303, section 2.6: dummy packets are discarded without an error.
#[test]
fn rfc4303_2_6_dummy_packet_discarded() {
    let mut packet = build(&mut tx(1), 59, &[0; 10]);
    assert!(matches!(rx().open(&mut packet), Ok(None)));
}

// RFC 4303, section 2.2.1: only the low 32 bits of the ESN are sent.
#[test]
fn rfc4303_2_2_1_esn_sends_low_bits_only() {
    let mut tx = Outbound::new(SPI, true, Clear { block: 1 }).unwrap();
    let mut rx = Inbound::new(SPI, true, Clear { block: 1 }).unwrap();
    let packet = build(&mut tx, 17, b"data");
    assert_eq!(packet[4..8], 1u32.to_be_bytes());
    assert_eq!(packet.len(), build(&mut self::tx(1), 17, b"data").len());
    assert!(accept(&mut rx, &packet).is_ok());
}

// RFC 4303, section 3.4.3: duplicates are rejected.
#[test]
fn rfc4303_3_4_3_duplicate_rejected() {
    let packet = stream(1).remove(0);
    let mut rx = rx();
    assert!(accept(&mut rx, &packet).is_ok());
    assert_eq!(accept(&mut rx, &packet), Err(Error::Replay));
}

// RFC 4303, section 3.4.3: the receiver may disable anti-replay.
#[test]
fn rfc4303_3_4_3_disabled_anti_replay_accepts_duplicate() {
    let packet = stream(1).remove(0);
    let mut rx = rx().without_anti_replay();
    assert!(accept(&mut rx, &packet).is_ok());
    assert!(accept(&mut rx, &packet).is_ok());
}

// RFC 4303, section 3.4.3: a window of at least 32 MUST be supported.
#[test]
fn rfc4303_3_4_3_minimum_window() {
    let packets = stream(33);
    let mut rx = rx();
    assert!(accept(&mut rx, &packets[32]).is_ok());
    assert!(accept(&mut rx, &packets[1]).is_ok());
}

// RFC 4303, section 3.4.3: a window of 64 SHOULD be the default.
#[test]
fn rfc4303_3_4_3_default_window() {
    let packets = stream(100);
    let mut rx = rx();
    assert!(accept(&mut rx, &packets[99]).is_ok());
    assert!(accept(&mut rx, &packets[36]).is_ok());
}

// RFC 4303, section 3.4.3: the window moves only after a valid ICV.
#[test]
fn rfc4303_3_4_3_forged_packet_keeps_window() {
    let packets = stream(100);
    let mut forged = packets[99].clone();
    *forged.last_mut().unwrap() ^= 1;
    let mut rx = rx();
    assert_eq!(accept(&mut rx, &forged), Err(Error::Integrity));
    assert!(accept(&mut rx, &packets[0]).is_ok());
    assert!(accept(&mut rx, &packets[99]).is_ok());
}

// RFC 4303, section 3.4.4: a modified packet is discarded.
#[test]
fn rfc4303_3_4_4_tampered_packet_rejected() {
    let packet = build(&mut tx(1), 17, b"data");
    for i in 0..packet.len() {
        let mut bad = packet.clone();
        bad[i] ^= 1;
        assert!(accept(&mut rx(), &bad).is_err(), "octet {i}");
    }
}

// RFC 4303, section 4: the number stays readable for the audit log.
#[test]
fn rfc4303_4_header_intact_after_failure() {
    let mut packet = build(&mut tx(1), 17, b"data");
    *packet.last_mut().unwrap() ^= 1;
    assert!(rx().open(&mut packet).is_err());
    assert_eq!(packet[..4], SPI.to_be_bytes());
    assert_eq!(sequence(&packet), Some(1));
}