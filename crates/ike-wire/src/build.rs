//! Message and payload chain builders, RFC 7296, sections 3.1, 3.2, 3.14.

use crate::payload::GENERIC_LEN;
use crate::{Error, Header, Sk, HEADER_LEN, SK};

/// Offset of Next Payload in the IKE header (RFC 7296, section 3.1).
const FIRST_NEXT_AT: usize = 16;
/// Offset of Length in the IKE header (RFC 7296, section 3.1).
const LENGTH_AT: usize = 24;

/// Writes one message, clear or ending in `SK`, into the caller's buffer
/// (RFC 7296, sections 3.1, 3.2 and 3.14).
#[derive(Debug)]
pub struct Builder<'a> {
    out: &'a mut [u8],
    /// Octets of the message so far.
    len: usize,
    /// Offset of the Next Payload field to set (RFC 7296, section 3.2).
    link: usize,
}

impl<'a> Builder<'a> {
    /// Starts a message (RFC 7296, section 3.1). `header.next_payload` is
    /// ignored: the builder links the chain itself. A short buffer is
    /// reported by `append` or `finish`.
    pub fn new(out: &'a mut [u8], header: &Header) -> Self {
        if let Some(fixed) = out.get_mut(..HEADER_LEN) {
            header.write(fixed);
        }
        Builder {
            out,
            len: HEADER_LEN,
            link: FIRST_NEXT_AT,
        }
    }

    /// Appends one payload with the critical bit clear (RFC 7296,
    /// section 3.2). `data` is the body without the generic header.
    ///
    /// Type zero, `SK` (RFC 7296, section 3.14) and a body that overflows
    /// Payload Length are `Malformed`. On error nothing is changed.
    pub fn append(&mut self, kind: u8, data: &[u8]) -> Result<(), Error> {
        let end = append(self.out, self.len, kind, data)?;
        self.out[self.link] = kind;
        self.link = self.len;
        self.len = end;
        Ok(())
    }

    /// Appends `SK` as the last payload, sets Length and returns the layout;
    /// `icv.end` is the message size (RFC 7296, section 3.14).
    ///
    /// `first` is the type of the first inner payload, zero if none.
    /// `data_len` counts the inner payloads, Padding and Pad Length. IV,
    /// ciphertext and checksum are zeroed for the caller to fill; both
    /// lengths are already final, as the checksum covers them.
    pub fn finish_sk(
        mut self,
        first: u8,
        iv_len: usize,
        data_len: usize,
        icv_len: usize,
    ) -> Result<Sk, Error> {
        // Pad Length takes at least one octet (RFC 7296, section 3.14).
        if data_len == 0 {
            return Err(Error::Malformed);
        }
        let size = GENERIC_LEN
            .checked_add(iv_len)
            .and_then(|n| n.checked_add(data_len))
            .and_then(|n| n.checked_add(icv_len))
            .ok_or(Error::Malformed)?;
        let field = u16::try_from(size).map_err(|_| Error::Malformed)?;
        let start = self.len;
        let end = start.checked_add(size).ok_or(Error::BufferTooSmall)?;
        let payload = self.out.get_mut(start..end).ok_or(Error::BufferTooSmall)?;
        payload.fill(0);
        // Next Payload of `SK` names the first inner payload
        // (RFC 7296, section 3.14).
        payload[0] = first;
        payload[2..GENERIC_LEN].copy_from_slice(&field.to_be_bytes());
        self.out[self.link] = SK;
        self.len = end;
        self.finish()?;
        Ok(Sk::at(
            first,
            start + GENERIC_LEN,
            iv_len,
            data_len,
            icv_len,
        ))
    }

    /// Sets Length and returns the message size (RFC 7296, section 3.1).
    pub fn finish(self) -> Result<usize, Error> {
        let total = u32::try_from(self.len).map_err(|_| Error::Malformed)?;
        if self.out.len() < self.len {
            return Err(Error::BufferTooSmall);
        }
        self.out[LENGTH_AT..HEADER_LEN].copy_from_slice(&total.to_be_bytes());
        Ok(self.len)
    }
}

/// Writes a payload chain without an IKE header: the content of `SK` before
/// encryption (RFC 7296, sections 3.2 and 3.14).
#[derive(Debug)]
pub struct Chain<'a> {
    out: &'a mut [u8],
    /// Octets of the chain so far.
    len: usize,
    /// Type of the first payload, zero if none (RFC 7296, section 3.14).
    first: u8,
    /// Offset of the last payload, whose first octet is Next Payload
    /// (RFC 7296, section 3.2).
    last: Option<usize>,
}

impl<'a> Chain<'a> {
    /// Starts an empty chain (RFC 7296, section 3.2).
    pub fn new(out: &'a mut [u8]) -> Self {
        Chain {
            out,
            len: 0,
            first: 0,
            last: None,
        }
    }

    /// Appends one payload; same rules as `Builder::append`
    /// (RFC 7296, section 3.2).
    pub fn append(&mut self, kind: u8, data: &[u8]) -> Result<(), Error> {
        let end = append(self.out, self.len, kind, data)?;
        match self.last {
            Some(at) => self.out[at] = kind,
            None => self.first = kind,
        }
        self.last = Some(self.len);
        self.len = end;
        Ok(())
    }

    /// Returns the first payload type, for `Builder::finish_sk`, and the
    /// chain size (RFC 7296, section 3.14).
    pub fn finish(self) -> (u8, usize) {
        (self.first, self.len)
    }
}

/// Writes one payload at `start` and returns its end; Next Payload is left
/// zero (RFC 7296, section 3.2). On error nothing is changed.
fn append(out: &mut [u8], start: usize, kind: u8, data: &[u8]) -> Result<usize, Error> {
    if kind == 0 || kind == SK {
        return Err(Error::Malformed);
    }
    let size = data
        .len()
        .checked_add(GENERIC_LEN)
        .ok_or(Error::Malformed)?;
    let field = u16::try_from(size).map_err(|_| Error::Malformed)?;
    let end = start.checked_add(size).ok_or(Error::BufferTooSmall)?;
    let payload = out.get_mut(start..end).ok_or(Error::BufferTooSmall)?;
    // Next Payload stays zero until another payload follows; the reserved
    // bits are zero (RFC 7296, section 3.2).
    payload[..2].fill(0);
    payload[2..GENERIC_LEN].copy_from_slice(&field.to_be_bytes());
    payload[GENERIC_LEN..].copy_from_slice(data);
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_1_private_first_next_at_constant() {
        // RFC 7296, Section 3.1: Next Payload field is located at offset 16 in the IKE header.
        assert_eq!(FIRST_NEXT_AT, 16);
    }

    #[test]
    fn rfc7296_sec3_1_private_length_at_constant() {
        // RFC 7296, Section 3.1: Length field is located at offset 24 in the IKE header.
        assert_eq!(LENGTH_AT, 24);
    }

    #[test]
    fn rfc7296_sec3_2_private_append_valid_payload() {
        // RFC 7296, Section 3.2: Verify append formats generic payload header (Next Payload=0, Critical=0, Length=8).
        let mut buf = [0u8; 32];
        let data = [0xAA, 0xBB, 0xCC, 0xDD];
        let end = append(&mut buf, 0, 33, &data).expect("Valid append MUST succeed");

        assert_eq!(end, 8); // GENERIC_LEN (4) + data.len() (4)
        assert_eq!(buf[0], 0); // Next Payload initialized to 0
        assert_eq!(buf[1], 0); // Critical bit and reserved bits zeroed
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 8); // Payload Length = 8
        assert_eq!(&buf[4..8], &data);
    }

    #[test]
    fn rfc7296_sec3_2_private_append_type_zero_rejection() {
        // RFC 7296, Section 3.2: Payload Type 0 indicates "No Next Payload" and MUST NOT be appended as a payload type.
        let mut buf = [0u8; 32];
        let err = append(&mut buf, 0, 0, &[1, 2, 3]).expect_err("Payload type 0 MUST be rejected with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_14_private_append_type_sk_rejection() {
        // RFC 7296, Section 3.14: SK payload (type 46) cannot be appended as a standard payload body.
        let mut buf = [0u8; 32];
        let err = append(&mut buf, 0, SK, &[1, 2, 3]).expect_err("Payload type SK MUST be rejected in append with Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_2_private_append_buffer_too_small() {
        // RFC 7296, Section 3.1: Buffer smaller than start + generic header + data MUST return Error::BufferTooSmall.
        let mut buf = [0u8; 6];
        let err = append(&mut buf, 0, 33, &[1, 2, 3, 4]).expect_err("Short buffer MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_2_private_append_data_overflow() {
        // RFC 7296, Section 3.2: Payload Length is 16-bit integer. Body overflowing u16::MAX MUST return Error::Malformed.
        let mut buf = [0u8; 10];
        let dummy = [0u8; 65532]; // 65532 + 4 = 65536 > u16::MAX
        let err = append(&mut buf, 0, 33, &dummy).expect_err("Payload length exceeding u16::MAX MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_1_private_builder_new_short_buffer() {
        // RFC 7296, Section 3.1: Builder created with buffer shorter than HEADER_LEN (28 octets) MUST return Error::BufferTooSmall on finish.
        let mut buf = [0u8; 10];
        let hdr = Header {
            spi_i: [1; 8],
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 0,
        };
        let builder = Builder::new(&mut buf, &hdr);
        let err = builder.finish().expect_err("Finish on short output buffer MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_2_private_builder_multiple_append() {
        // RFC 7296, Section 3.2: Builder correctly links Next Payload fields across multiple appended payloads.
        let mut buf = [0u8; 64];
        let hdr = Header {
            spi_i: [1; 8],
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 0,
        };
        let mut builder = Builder::new(&mut buf, &hdr);
        builder.append(33, &[1, 2, 3, 4]).expect("Appends SA payload");
        builder.append(34, &[5, 6]).expect("Appends KE payload");
        let total = builder.finish().expect("Finish succeeds");

        assert_eq!(total, 28 + 8 + 6);
        assert_eq!(buf[16], 33); // Header next payload set to SA (33)
        assert_eq!(buf[28], 34); // SA next payload set to KE (34)
        assert_eq!(buf[36], 0);  // KE next payload remains 0
    }

    #[test]
    fn rfc7296_sec3_14_private_builder_finish_sk_zero_data_len() {
        // RFC 7296, Section 3.14: Pad Length takes at least 1 octet, so data_len == 0 MUST return Error::Malformed.
        let mut buf = [0u8; 128];
        let hdr = Header {
            spi_i: [1; 8],
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 0,
        };
        let builder = Builder::new(&mut buf, &hdr);
        let err = builder.finish_sk(33, 16, 0, 12).expect_err("data_len = 0 MUST return Error::Malformed");
        assert_eq!(err, Error::Malformed);
    }

    #[test]
    fn rfc7296_sec3_14_private_builder_finish_sk_short_buffer() {
        // RFC 7296, Section 3.14: Buffer too small for SK payload MUST return Error::BufferTooSmall.
        let mut buf = [0u8; 32];
        let hdr = Header {
            spi_i: [1; 8],
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 0,
        };
        let builder = Builder::new(&mut buf, &hdr);
        let err = builder.finish_sk(33, 16, 32, 12).expect_err("Buffer too small for SK payload MUST return Error::BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_1_private_builder_finish_sets_header_length() {
        // RFC 7296, Section 3.1: Builder::finish updates the 32-bit total message length field in the IKE header.
        let mut buf = [0u8; 64];
        let hdr = Header {
            spi_i: [1; 8],
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: 34,
            flags: 0x08,
            message_id: 1,
        };
        let mut builder = Builder::new(&mut buf, &hdr);
        builder.append(33, &[0xAA; 8]).expect("Appends SA payload");
        let len = builder.finish().expect("Finish MUST succeed");

        assert_eq!(len, 40); // 28 + 12
        assert_eq!(u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]), 40);
    }

    #[test]
    fn rfc7296_sec3_2_private_chain_empty() {
        // RFC 7296, Section 3.2 & 3.14: Empty Chain returns first payload 0 and length 0.
        let mut buf = [0u8; 32];
        let chain = Chain::new(&mut buf);
        let (first, len) = chain.finish();
        assert_eq!(first, 0);
        assert_eq!(len, 0);
    }

    #[test]
    fn rfc7296_sec3_2_private_chain_single_payload() {
        // RFC 7296, Section 3.2: Single payload chain sets first payload type and updates length correctly.
        let mut buf = [0u8; 32];
        let mut chain = Chain::new(&mut buf);
        chain.append(33, &[1, 2, 3, 4]).expect("Appends SA payload");
        let (first, len) = chain.finish();

        assert_eq!(first, 33);
        assert_eq!(len, 8);
        assert_eq!(buf[0], 0); // Next Payload of last element remains 0
    }

    #[test]
    fn rfc7296_sec3_2_private_chain_multiple_payloads() {
        // RFC 7296, Section 3.2: Multiple payload chain links Next Payload octets sequentially.
        let mut buf = [0u8; 64];
        let mut chain = Chain::new(&mut buf);
        chain.append(44, &[1, 2]).expect("Appends TS_i (44)");
        chain.append(45, &[3, 4, 5, 6]).expect("Appends TS_r (45)");
        let (first, len) = chain.finish();

        assert_eq!(first, 44);
        assert_eq!(len, 6 + 8); // (4+2) + (4+4) = 14
        assert_eq!(buf[0], 45); // First payload's Next Payload points to 45
        assert_eq!(buf[6], 0);  // Second payload's Next Payload is 0
    }
}
