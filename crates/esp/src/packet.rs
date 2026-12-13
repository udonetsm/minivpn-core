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
