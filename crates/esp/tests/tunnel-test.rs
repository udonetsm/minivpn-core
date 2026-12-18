use esp::{Error, Header, Inbound, Open, Outbound, Seal, Transform};

const SPI: u32 = 0x1234_5678;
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
        iv.fill(0xcc);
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

fn make_ipv4_packet(payload_len: usize) -> Vec<u8> {
    let total_len = 20 + payload_len;
    let mut ip = vec![0u8; total_len];
    ip[0] = 0x45; // IPv4, IHL 5 (20 bytes)
    let len_bytes = (total_len as u16).to_be_bytes();
    ip[2] = len_bytes[0];
    ip[3] = len_bytes[1];
    ip[8] = 64; // TTL
    ip[9] = 17; // UDP
    for i in 0..payload_len {
        ip[20 + i] = (i & 0xff) as u8;
    }
    ip
}

fn make_ipv6_packet(payload_len: usize) -> Vec<u8> {
    let mut ip = vec![0u8; 40 + payload_len];
    ip[0] = 0x60; // IPv6
    let len_bytes = (payload_len as u16).to_be_bytes();
    ip[4] = len_bytes[0];
    ip[5] = len_bytes[1];
    ip[6] = 17; // UDP next header
    ip[7] = 64; // Hop Limit
    for i in 0..payload_len {
        ip[40 + i] = (i & 0xff) as u8;
    }
    ip
}

// RFC 4303 section 2.7 & RFC 791: Tunnel mode ESP processing drops TFC padding
// from inner IPv4 packet based on IPv4 Total Length field.
#[test]
fn rfc4303_2_7_tunnel_mode_ipv4_tfc_padding_discarded() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let raw_ip = make_ipv4_packet(16); // 36 bytes IPv4 packet
    let tfc_padding = [0xee; 20]; // 20 bytes TFC padding

    let mut payload_with_tfc = raw_ip.clone();
    payload_with_tfc.extend_from_slice(&tfc_padding);

    // Next Header 4 = IPv4
    let mut packet = vec![0; tx.packet_len(payload_with_tfc.len()).unwrap()];
    let len = tx.seal(4, &payload_with_tfc, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 4);

    let inner_ip = opened.inner_packet().unwrap();
    assert_eq!(inner_ip, raw_ip.as_slice());
}

// RFC 4303 section 2.7 & RFC 8200: Tunnel mode ESP processing drops TFC padding
// from inner IPv6 packet based on IPv6 Payload Length field.
#[test]
fn rfc4303_2_7_tunnel_mode_ipv6_tfc_padding_discarded() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let raw_ipv6 = make_ipv6_packet(24); // 64 bytes IPv6 packet
    let tfc_padding = [0xff; 16]; // 16 bytes TFC padding

    let mut payload_with_tfc = raw_ipv6.clone();
    payload_with_tfc.extend_from_slice(&tfc_padding);

    // Next Header 41 = IPv6
    let mut packet = vec![0; tx.packet_len(payload_with_tfc.len()).unwrap()];
    let len = tx.seal(41, &payload_with_tfc, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.next_header, 41);

    let inner_ipv6 = opened.inner_packet().unwrap();
    assert_eq!(inner_ipv6, raw_ipv6.as_slice());
}

// RFC 4303 section 2.7: Non-IP payload (e.g. Next Header = 17 for UDP) is returned unchanged.
#[test]
fn rfc4303_2_7_tunnel_mode_non_ip_payload_preserved() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let raw_payload = b"arbitrary non IP transport data";
    let mut packet = vec![0; tx.packet_len(raw_payload.len()).unwrap()];
    let len = tx.seal(17, raw_payload, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    let inner = opened.inner_packet().unwrap();
    assert_eq!(inner, raw_payload);
}

// RFC 791 section 3.1 & RFC 4303 section 2.7: Malformed inner IPv4 packet shorter than 20 bytes.
#[test]
fn rfc791_3_1_malformed_inner_ipv4_header_too_short() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let short_ipv4 = [0x45, 0x00, 0x00, 0x10]; // Total len 16 < 20
    let mut packet = vec![0; tx.packet_len(short_ipv4.len()).unwrap()];
    let len = tx.seal(4, &short_ipv4, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.inner_packet(), Err(Error::Malformed));
}

// RFC 8200 section 3 & RFC 4303 section 2.7: Malformed inner IPv6 packet shorter than 40 bytes.
#[test]
fn rfc8200_3_malformed_inner_ipv6_header_too_short() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let short_ipv6 = [0x60, 0x00, 0x00, 0x00, 0x00, 0x10]; // 6 bytes < 40
    let mut packet = vec![0; tx.packet_len(short_ipv6.len()).unwrap()];
    let len = tx.seal(41, &short_ipv6, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.inner_packet(), Err(Error::Malformed));
}

// RFC 791 section 3.1 & RFC 4303 section 2.7: Inner IPv4 packet declaring Total Length less than header size.
#[test]
fn rfc791_3_1_malformed_inner_ipv4_invalid_total_length() {
    let mut tx = Outbound::new(SPI, false, ClearTransform).unwrap();
    let mut rx = Inbound::new(SPI, false, ClearTransform).unwrap();

    let mut invalid_ipv4 = vec![0u8; 25];
    invalid_ipv4[0] = 0x45;
    invalid_ipv4[3] = 10; // Total len 10 < 20

    let mut packet = vec![0; tx.packet_len(invalid_ipv4.len()).unwrap()];
    let len = tx.seal(4, &invalid_ipv4, &mut packet).unwrap();

    let opened = rx.open(&mut packet[..len]).unwrap().unwrap();
    assert_eq!(opened.inner_packet(), Err(Error::Malformed));
}