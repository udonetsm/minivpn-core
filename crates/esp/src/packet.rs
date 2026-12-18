//! ESP packet layout (RFC 4303, section 2).
//!
//! `SPI | Sequence Number | IV | ciphertext | ICV`, where the plaintext of
//! the ciphertext is `payload | padding | Pad Length | Next Header`.

use crate::Error;

/// SPI and Sequence Number fields (RFC 4303, sections 2.1 and 2.2).
const HEADER_LEN: usize = 8;
/// Pad Length and Next Header fields (RFC 4303, sections 2.5 and 2.6).
const TRAILER_LEN: usize = 2;
/// Required ciphertext alignment (RFC 4303, section 2.4).
const ALIGN: usize = 4;

/// Mutable view of the variable parts of a packet.
pub(crate) struct Parts<'a> {
    pub iv: &'a mut [u8],
    pub data: &'a mut [u8],
    pub icv: &'a mut [u8],
}

/// Sizes of a packet to be built.
pub(crate) struct Layout {
    pad_len: usize,
    data_len: usize,
    pub total: usize,
}

/// Computes the sizes for a payload; `lengths` is IV, block and ICV length
/// (RFC 4303, section 2.4).
pub(crate) fn layout(
    payload_len: usize,
    (iv_len, block_len, icv_len): (usize, usize, usize),
) -> Result<Layout, Error> {
    // Least common multiple of the block size and 4 (RFC 4303, section 2.4).
    let block = block_len.max(1);
    let align = match block % ALIGN {
        0 => block,
        2 => block * 2,
        _ => block * ALIGN,
    };
    let unpadded = payload_len
        .checked_add(TRAILER_LEN)
        .ok_or(Error::BufferTooSmall)?;
    let pad_len = (align - unpadded % align) % align;
    // Pad Length is a single octet (RFC 4303, section 2.5).
    if pad_len > usize::from(u8::MAX) {
        return Err(Error::Padding);
    }
    let data_len = unpadded.checked_add(pad_len).ok_or(Error::BufferTooSmall)?;
    let total = data_len
        .checked_add(HEADER_LEN + iv_len + icv_len)
        .ok_or(Error::BufferTooSmall)?;
    Ok(Layout {
        pad_len,
        data_len,
        total,
    })
}

/// Lays out a plaintext packet and returns its length and parts.
/// IV and ICV are left for the transform to fill (RFC 4303, section 3.3.2).
pub(crate) fn build<'a>(
    spi: u32,
    seq: u64,
    lengths: (usize, usize, usize),
    next_header: u8,
    payload: &[u8],
    packet: &'a mut [u8],
) -> Result<(usize, Parts<'a>), Error> {
    let Layout {
        pad_len,
        data_len,
        total,
    } = layout(payload.len(), lengths)?;
    let iv_len = lengths.0;
    let packet = packet.get_mut(..total).ok_or(Error::BufferTooSmall)?;

    let (header, rest) = packet.split_at_mut(HEADER_LEN);
    header[..4].copy_from_slice(&spi.to_be_bytes());
    // Only the low-order 32 bits are transmitted (RFC 4303, section 2.2.1).
    header[4..].copy_from_slice(&(seq as u32).to_be_bytes());

    let (iv, rest) = rest.split_at_mut(iv_len);
    let (data, icv) = rest.split_at_mut(data_len);

    let (body, trailer) = data.split_at_mut(payload.len());
    body.copy_from_slice(payload);
    // Padding octets are 1, 2, 3, ... (RFC 4303, section 2.4).
    for (octet, value) in trailer[..pad_len].iter_mut().zip(1..=u8::MAX) {
        *octet = value;
    }
    // `layout` guarantees that the value fits into one octet.
    trailer[pad_len] = pad_len as u8;
    trailer[pad_len + 1] = next_header;

    Ok((total, Parts { iv, data, icv }))
}

/// Splits a received packet into the low-order sequence number and parts
/// (RFC 4303, section 2).
pub(crate) fn parse(
    packet: &mut [u8],
    iv_len: usize,
    icv_len: usize,
) -> Result<(u32, Parts<'_>), Error> {
    let data_len = packet
        .len()
        .checked_sub(HEADER_LEN + iv_len + icv_len)
        .ok_or(Error::Malformed)?;
    // The smallest aligned ciphertext is 4 octets (RFC 4303, section 2.4).
    if data_len < ALIGN || data_len % ALIGN != 0 {
        return Err(Error::Malformed);
    }
    let (header, rest) = packet.split_at_mut(HEADER_LEN);
    let seq = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let (iv, rest) = rest.split_at_mut(iv_len);
    let (data, icv) = rest.split_at_mut(data_len);
    Ok((seq, Parts { iv, data, icv }))
}

/// Checks and strips the ESP trailer of a decrypted block, returning
/// Next Header and payload (RFC 4303, sections 2.4 and 3.4.4).
pub(crate) fn unpad(data: &[u8]) -> Result<(u8, &[u8]), Error> {
    let [body @ .., pad_len, next_header] = data else {
        return Err(Error::Malformed);
    };
    let end = body
        .len()
        .checked_sub(usize::from(*pad_len))
        .ok_or(Error::Padding)?;
    let (payload, padding) = body.split_at(end);
    // Inspect the default padding content (RFC 4303, section 2.4).
    if padding.iter().zip(1..=u8::MAX).any(|(&octet, value)| octet != value) {
        return Err(Error::Padding);
    }
    Ok((*next_header, payload))
}


#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4303, section 2.4: the plaintext to be encrypted (payload,
    // Padding, Pad Length, Next Header) is a multiple of the block size,
    // and the ciphertext terminates on a 4-byte boundary.
    #[test]
    fn rfc4303_2_4_layout_aligns_block_and_four() {
        let iv_len = 8;
        let block_len = 16;
        let icv_len = 16;
        let payload_len = 5;
        let l = layout(payload_len, (iv_len, block_len, icv_len)).unwrap();
        // payload + pad + Pad Length + Next Header
        let data_len = l.total - HEADER_LEN - iv_len - icv_len;
        assert_eq!(data_len % block_len, 0, "plaintext must be block aligned");
        assert_eq!(data_len % ALIGN, 0, "ciphertext must be 4-byte aligned");
        assert_eq!(l.pad_len, data_len - payload_len - TRAILER_LEN);
        assert!(l.pad_len <= usize::from(u8::MAX));
    }

    // RFC 4303, section 2.4: with a stream/combined mode that has no block
    // constraint, padding only needs to align the ICV on a 4-byte boundary.
    #[test]
    fn rfc4303_2_4_layout_stream_mode_aligns_four() {
        let iv_len = 8;
        let block_len = 1;
        let icv_len = 12;
        let payload_len = 5;
        let l = layout(payload_len, (iv_len, block_len, icv_len)).unwrap();
        let data_len = l.total - HEADER_LEN - iv_len - icv_len;
        assert_eq!(data_len % ALIGN, 0);
        assert_eq!(l.pad_len, data_len - payload_len - TRAILER_LEN);
    }

    // RFC 4303, section 2.5: Pad Length is a single octet, range 0..=255.
    // A padding modulus that would need more MUST be rejected.
    #[test]
    fn rfc4303_2_5_layout_rejects_pad_len_over_255() {
        let res = layout(0, (8, 1024, 16));
        assert!(matches!(res, Err(Error::Padding)));
    }

    // RFC 4303, sections 2.1 and 2.2: SPI and the low-order 32 bits of the
    // Sequence Number are transmitted in network byte order.
    #[test]
    fn rfc4303_2_2_build_writes_spi_and_low_sequence() {
        let lengths = (8, 16, 16);
        let spi = 0x1234_5678u32;
        let seq = 0x0000_0001_0000_0002u64;
        let payload = [1u8, 2, 3, 4, 5];
        let l = layout(payload.len(), lengths).unwrap();
        let mut packet = [0u8; 48];
        let buf = &mut packet[..l.total];
        let (len, _parts) =
            build(spi, seq, lengths, 6, &payload, buf).unwrap();
        assert_eq!(len, l.total);
        assert_eq!(&packet[0..4], &spi.to_be_bytes()[..]);
        assert_eq!(&packet[4..8], &(seq as u32).to_be_bytes()[..]);
    }

    // RFC 4303, section 2.4: the default Padding octets are 1, 2, 3, ...
    // followed by Pad Length and Next Header.
    #[test]
    fn rfc4303_2_4_build_default_padding_sequence() {
        let lengths = (8, 16, 16);
        let payload = [0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let l = layout(payload.len(), lengths).unwrap();
        let mut packet = [0u8; 48];
        let buf = &mut packet[..l.total];
        let (len, _parts) =
            build(1, 1, lengths, 6, &payload, buf).unwrap();
        let packet = &buf[..len];
        assert_eq!(len, l.total);
        let data_at = HEADER_LEN + lengths.0;
        let trailer_at = data_at + payload.len();
        // payload copied verbatim
        assert_eq!(&packet[data_at..trailer_at], &payload[..]);
        // padding octets 1..=pad_len
        for (i, &b) in packet[trailer_at..trailer_at + l.pad_len]
            .iter()
            .enumerate()
        {
            assert_eq!(b, (i + 1) as u8);
        }
        assert_eq!(packet[trailer_at + l.pad_len], l.pad_len as u8);
        assert_eq!(packet[trailer_at + l.pad_len + 1], 6);
    }

    // RFC 4303, section 2: the output buffer must hold the whole packet.
    #[test]
    fn rfc4303_2_build_rejects_small_buffer() {
        let lengths = (8, 16, 16);
        let payload = [1u8, 2, 3, 4, 5];
        let l = layout(payload.len(), lengths).unwrap();
        let mut packet = [0u8; 47];
        let buf = &mut packet[..l.total - 1];
        let res = build(1, 1, lengths, 6, &payload, buf);
        assert!(matches!(res, Err(Error::BufferTooSmall)));
    }

    // RFC 4303, section 2: the packet begins with SPI and Sequence Number
    // (8 octets); anything shorter is malformed.
    #[test]
    fn rfc4303_2_parse_rejects_short_packet() {
        let mut packet = [0u8; 7];
        let res = parse(&mut packet, 8, 16);
        assert!(matches!(res, Err(Error::Malformed)));
    }

    // RFC 4303, section 2.4: the ciphertext ends on a 4-byte boundary.
    #[test]
    fn rfc4303_2_4_parse_rejects_unaligned_ciphertext() {
        let mut packet = [0u8; HEADER_LEN + 8 + 1 + 16];        let res = parse(&mut packet, 8, 16);
        assert!(matches!(res, Err(Error::Malformed)));
    }

    // RFC 4303, section 2.2: parse yields the low-order 32 bits of the
    // Sequence Number in network byte order.
    #[test]
    fn rfc4303_2_2_parse_reads_low_sequence() {
        let iv_len = 8;
        let icv_len = 16;
        let mut packet = [0u8; HEADER_LEN + 8 + ALIGN + 16];
        let seq_low = 0x0506_0708u32;
        packet[4..8].copy_from_slice(&seq_low.to_be_bytes());
        let (seq, _parts) = parse(&mut packet, iv_len, icv_len).unwrap();
        assert_eq!(seq, seq_low);
    }

    // RFC 4303, section 2.5: Pad Length zero means no padding octets.
    #[test]
    fn rfc4303_2_5_unpad_zero_padding() {
        let data = [1u8, 2, 3, 0, 17];
        let (nh, rest) = unpad(&data).unwrap();
        let payload = [1u8, 2, 3];
        assert_eq!(nh, 17);
        assert_eq!(rest, payload);
    }

    // RFC 4303, section 2.4: default Padding is 1, 2, 3, ...
    #[test]
    fn rfc4303_2_4_unpad_default_padding() {
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let data = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 3, 6];
        let (nh, rest) = unpad(&data).unwrap();
        assert_eq!(nh, 6);
        assert_eq!(rest, payload);
    }

    // RFC 4303, section 2.4: when the default padding scheme is used the
    // receiver SHOULD inspect the Padding field; wrong contents are invalid.
    #[test]
    fn rfc4303_2_4_unpad_rejects_bad_padding_sequence() {
        let data = [0u8, 0, 0, 0, 1, 3, 2, 6];
        assert!(matches!(unpad(&data), Err(Error::Padding)));
    }

    // RFC 4303, section 2.5: Pad Length must not exceed the available
    // padding octets before it.
    #[test]
    fn rfc4303_2_5_unpad_rejects_pad_len_beyond_data() {
        let data = [0u8, 5, 0]; // Pad Length = 5, only 1 octet before it
        assert!(matches!(unpad(&data), Err(Error::Padding)));
    }

    // RFC 4303, section 2: the ESP trailer is at least Pad Length and Next
    // Header; shorter decrypted data is malformed.
    #[test]
    fn rfc4303_2_unpad_rejects_short_data() {
        let data = [0u8; 1];
        assert!(matches!(unpad(&data), Err(Error::Malformed)));
    }
}