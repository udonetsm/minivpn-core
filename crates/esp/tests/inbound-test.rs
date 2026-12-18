use esp::{Error, Header, Inbound, Open, Outbound, Seal, Transform};

const SPI: u32 = 0x1020_3040;
const IV_LEN: usize = 8;
const ICV_LEN: usize = 4;

struct ClearTransform;

fn compute_icv(header: Header, iv: &[u8], data: &[u8]) -> [u8; ICV_LEN] {
    let spi_bytes = header.spi.to_be_bytes();
    let seq_bytes = header.seq.to_be_bytes();
    let esn_bytes = [u8::from(header.esn)];
    let mut hash: u32 = 0x811c_9dc5;
    for &b in spi_bytes
        .iter()
        .chain(&seq_bytes)
        .chain(&esn_bytes)
        .chain(iv)
        .chain(data)
    {
        hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    hash.to_be_bytes()
}

impl Transform for ClearTransform {
    fn iv_len(&self) -> usize {
        IV_LEN
    }
    fn icv_len(&self) -> usize {
        ICV_LEN
    }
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
        iv.fill(0xaa);
        icv.copy_from_slice(&compute_icv(header, iv, data));
        Ok(())
    }
    fn open(
        &mut self,
        header: Header,
        iv: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        if compute_icv(header, iv, data) != icv {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

fn create_outbound(spi: u32) -> Outbound<ClearTransform> {
    Outbound::new(spi, false, ClearTransform).unwrap()
}

fn create_inbound(spi: u32) -> Inbound<ClearTransform> {
    Inbound::new(spi, false, ClearTransform).unwrap()
}

fn build_packet(tx: &mut Outbound<ClearTransform>, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(next_header, payload, &mut packet).unwrap();
    packet.truncate(len);
    packet
}

// RFC 4303, section 2.1: The SPI value of zero (0) is reserved for local,
// implementation-specific use and MUST NOT be sent on the wire.
#[test]
fn rfc4303_2_1_spi_zero_reserved() {
    assert_eq!(
        Inbound::new(0, false, ClearTransform).err(),
        Some(Error::Spi)
    );
}

// RFC 4303, section 3.4.2: The caller selects the SA by SPI.
// If the packet SPI does not match the SA SPI, the packet is rejected.
#[test]
fn rfc4303_3_4_2_sa_lookup_spi_mismatch() {
    let mut tx = create_outbound(0x1111_2222);
    let mut rx = create_inbound(0x3333_4444);
    let mut packet = build_packet(&mut tx, 17, b"payload");

    assert_eq!(rx.open(&mut packet), Err(Error::Spi));
}

// RFC 4303, section 2: Packets that are too short to contain valid ESP header,
// IV, padding, and ICV are malformed.
#[test]
fn rfc4303_2_malformed_packet_rejected() {
    let mut rx = create_inbound(SPI);
    let mut short_packet = [0u8; 4];

    assert_eq!(rx.open(&mut short_packet), Err(Error::Malformed));
}

// RFC 4303, section 3.4.4.2: A valid ESP packet is authenticated, decrypted,
// and the original payload and Next Header are returned.
#[test]
fn rfc4303_3_4_4_2_valid_packet_decrypted() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI);
    let mut packet = build_packet(&mut tx, 17, b"hello esp");

    let opened = rx.open(&mut packet).unwrap().unwrap();
    assert_eq!(opened.next_header, 17);
    assert_eq!(opened.payload, b"hello esp");
}

// RFC 4303, section 2.6: The protocol value 59 (no next header) MUST be used
// to designate a dummy packet. Receivers MUST discard such packets without error.
#[test]
fn rfc4303_2_6_dummy_packet_discarded() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI);
    let mut packet = build_packet(&mut tx, 59, b"dummy data");

    let result = rx.open(&mut packet).unwrap();
    assert_eq!(result, None);
}

// RFC 4303, section 3.4.3: Replayed packets (duplicate sequence numbers)
// MUST be rejected before decryption.
#[test]
fn rfc4303_3_4_3_replay_packet_rejected() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI);
    let packet = build_packet(&mut tx, 17, b"packet 1");

    let mut copy1 = packet.clone();
    let mut copy2 = packet.clone();

    assert!(rx.open(&mut copy1).is_ok());
    assert_eq!(rx.open(&mut copy2), Err(Error::Replay));
}

// RFC 4303, section 3.4.3: When anti-replay is turned off, duplicate packets
// with repeated sequence numbers are accepted.
#[test]
fn rfc4303_3_4_3_anti_replay_disabled_accepts_duplicates() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI).without_anti_replay();
    let packet = build_packet(&mut tx, 17, b"repeat");

    let mut copy1 = packet.clone();
    let mut copy2 = packet.clone();

    let res1 = rx.open(&mut copy1).unwrap().unwrap();
    assert_eq!(res1.payload, b"repeat");

    let res2 = rx.open(&mut copy2).unwrap().unwrap();
    assert_eq!(res2.payload, b"repeat");
}

// RFC 4303, section 3.4.4.2: If the integrity check fails, the receiver MUST
// discard the received IP datagram as invalid and zero out unauthenticated payload.
#[test]
fn rfc4303_3_4_4_2_integrity_failure_rejected() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI);
    let mut packet = build_packet(&mut tx, 17, b"secret data");

    // Corrupt the ICV byte
    let len = packet.len();
    packet[len - 1] ^= 0xff;

    assert_eq!(rx.open(&mut packet), Err(Error::Integrity));
}

// RFC 4303, section 3.4.3 & section 3.4.4.2: The receive window is updated ONLY
// if the integrity verification succeeds. A packet that fails ICV does not advance window.
#[test]
fn rfc4303_3_4_4_2_integrity_failure_does_not_update_window() {
    let mut tx = create_outbound(SPI);
    let mut rx = create_inbound(SPI);

    let valid_packet = build_packet(&mut tx, 17, b"valid data");

    // Create a corrupted version of packet seq 1
    let mut corrupted_packet = valid_packet.clone();
    let last = corrupted_packet.len() - 1;
    corrupted_packet[last] ^= 0xff;

    // First attempt with corrupted packet fails integrity check
    assert_eq!(rx.open(&mut corrupted_packet), Err(Error::Integrity));

    // Valid packet with same sequence number (seq 1) should still be accepted
    // because window was not updated on integrity failure
    let mut valid_copy = valid_packet;
    let opened = rx.open(&mut valid_copy).unwrap().unwrap();
    assert_eq!(opened.payload, b"valid data");
}