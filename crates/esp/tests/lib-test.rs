// RFC 4303, section 2.1: SPI is a 32-bit field at bytes 0..4, network byte order.
#[test]
fn rfc4303_2_1_spi_reads_big_endian_nonzero() {
    let packet = [0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x01];
    assert_eq!(esp::spi(&packet), Some(0x1234_5678));
}

// RFC 4303, section 2.1: SPI value zero MUST NOT be sent on the wire.
#[test]
fn rfc4303_2_1_spi_rejects_reserved_zero() {
    let packet = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
    assert_eq!(esp::spi(&packet), None);
}

// RFC 4303, section 2: packet begins with two 4-byte fields (SPI, Seq).
#[test]
fn rfc4303_2_1_spi_rejects_short_packet() {
    assert_eq!(esp::spi(&[]), None);
    assert_eq!(esp::spi(&[0x01, 0x02, 0x03]), None);
}

// RFC 4303, section 2.2 and Figure 1: Sequence Number is 32-bit at
// bytes 4..8, network byte order.
#[test]
fn rfc4303_2_2_seq_reads_big_endian() {
    let packet = [0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04];
    assert_eq!(esp::sequence(&packet), Some(0x0102_0304));
}

// RFC 4303, section 2: packet begins with two 4-byte fields (SPI, Seq).
#[test]
fn rfc4303_2_2_seq_rejects_short_packet() {
    assert_eq!(esp::sequence(&[]), None);
    assert_eq!(esp::sequence(&[0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03]), None);
}

// RFC 4303, section 4: audit log includes the Sequence Number even when
// no valid SA exists (e.g. reserved SPI zero).
#[test]
fn rfc4303_4_seq_readable_with_reserved_spi() {
    let packet = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05];
    assert_eq!(esp::sequence(&packet), Some(5));
}