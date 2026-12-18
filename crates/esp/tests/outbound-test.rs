use esp::{sequence, spi, Error, Header, Inbound, Open, Outbound, Seal, Transform};

const SPI: u32 = 0x1122_3344;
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
        iv.fill(0xbb);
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

struct FailingTransform;

impl Transform for FailingTransform {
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
        _header: Header,
        _iv: &mut [u8],
        _data: &mut [u8],
        _icv: &mut [u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn open(
        &mut self,
        _header: Header,
        _iv: &[u8],
        _data: &mut [u8],
        _icv: &[u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
}

// RFC 4303, section 2.1: The SPI value of zero (0) is reserved for local,
// implementation-specific use and MUST NOT be sent on the wire.
#[test]
fn rfc4303_2_1_spi_zero_reserved() {
    assert_eq!(
        Outbound::new(0, false, ClearTransform).err(),
        Some(Error::Spi)
    );
}

// RFC 4303, section 3.3.3: Sequence Number Generation.
// The sequence counter increases by 1 for each transmitted packet.
#[test]
fn rfc4303_3_3_3_seq_number_increments() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let payload = b"test payload";

    let mut buf1 = vec![0; tx.packet_len(payload.len()).unwrap()];
    let mut buf2 = vec![0; tx.packet_len(payload.len()).unwrap()];
    let mut buf3 = vec![0; tx.packet_len(payload.len()).unwrap()];

    tx.seal(17, payload, &mut buf1).unwrap();
    tx.seal(17, payload, &mut buf2).unwrap();
    tx.seal(17, payload, &mut buf3).unwrap();

    assert_eq!(spi(&buf1), Some(SPI));
    assert_eq!(spi(&buf2), Some(SPI));
    assert_eq!(spi(&buf3), Some(SPI));

    assert_eq!(sequence(&buf1), Some(1));
    assert_eq!(sequence(&buf2), Some(2));
    assert_eq!(sequence(&buf3), Some(3));
}

// RFC 4303, section 2: Layout and calculation of total ESP packet size.
#[test]
fn rfc4303_2_packet_len_calculation() {
    let tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let payload_len = 10;
    let expected_len = tx.packet_len(payload_len).unwrap();

    let mut buf = vec![0; expected_len];
    let mut tx_mut = tx;
    let actual_len = tx_mut.seal(17, &vec![0; payload_len], &mut buf).unwrap();

    assert_eq!(actual_len, expected_len);
}

// RFC 4303, section 3.3.2.2: Combined Mode Packet Encryption and ICV calculation.
// Successfully seals packet and produces a valid ESP packet readable by Inbound.
#[test]
fn rfc4303_3_3_2_2_packet_sealing_successful() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let payload = b"outbound payload test";
    let mut buf = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(6, payload, &mut buf).unwrap();

    let opened = rx.open(&mut buf[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 6);
    assert_eq!(opened.payload, payload);
}

// RFC 4303, section 2.6: Next Header 59 MUST be used to designate a dummy packet.
#[test]
fn rfc4303_2_6_dummy_packet_outbound() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let payload = b"dummy payload";
    let mut buf = vec![0; tx.packet_len(payload.len()).unwrap()];
    let len = tx.seal(59, payload, &mut buf).unwrap();

    // Dummy packet is sealed by Outbound and discarded by Inbound returning Ok(None)
    let opened = rx.open(&mut buf[..len]).unwrap();
    assert_eq!(opened, None);
}

// RFC 4303, section 2: Providing a buffer smaller than packet_len returns Error::BufferTooSmall.
#[test]
fn rfc4303_2_buffer_too_small_error() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let payload = b"packet data";

    let small_len = tx.packet_len(payload.len()).unwrap() - 1;
    let mut buf = vec![0; small_len];

    assert_eq!(tx.seal(17, payload, &mut buf), Err(Error::BufferTooSmall));
}

// RFC 4303, section 3.3.3: A sequence number is consumed even if a later step fails,
// ensuring a sequence number is never used twice.
#[test]
fn rfc4303_3_3_3_seq_consumed_on_failure() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let payload = b"data";

    // Attempt 1 fails because buffer is too small (seq 1 consumed)
    let mut small_buf = [0u8; 4];
    assert_eq!(tx.seal(17, payload, &mut small_buf), Err(Error::BufferTooSmall));

    // Attempt 2 with valid buffer gets sequence number 2
    let mut valid_buf = vec![0; tx.packet_len(payload.len()).unwrap()];
    tx.seal(17, payload, &mut valid_buf).unwrap();

    assert_eq!(sequence(&valid_buf), Some(2));
}

// RFC 4303, section 3.3.2.2: Do not leave plaintext in the output buffer if transform seal fails.
#[test]
fn rfc4303_3_3_2_2_transform_failure_clears_buffer() {
    let mut tx = Outbound::new(SPI, false, FailingTransform).unwrap();
    let payload = b"secret data to clear";

    let mut buf = vec![0xff; tx.packet_len(payload.len()).unwrap()];
    assert_eq!(tx.seal(17, payload, &mut buf), Err(Error::Unsupported));

    // Buffer region used for packet layout should be zeroed out
    assert!(buf.iter().all(|&b| b == 0));
}