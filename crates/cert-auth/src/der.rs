//! Minimal DER reader, ITU-T X.690 section 8 and 10. Single-octet tags,
//! definite lengths; enough for the structures of RFC 5280, section 4.1.

use crate::Error;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;

/// One tag-length-value triple.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// Content octets.
    pub value: &'a [u8],
    /// Tag, length and content: what a signature or a comparison covers.
    pub whole: &'a [u8],
}

/// Splits the first element off `input` (X.690, section 8.1).
pub fn take(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let [tag, first, ..] = *input else {
        return Err(Error::Malformed);
    };
    // High-tag-number form is not used by the structures read here.
    if tag & 0x1f == 0x1f {
        return Err(Error::Malformed);
    }
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        // Long form, at most four length octets; indefinite is not DER.
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return Err(Error::Malformed);
        }
        let octets = input.get(2..2 + count).ok_or(Error::Malformed)?;
        (
            octets.iter().fold(0usize, |n, &b| n << 8 | usize::from(b)),
            2 + count,
        )
    };
    let end = head.checked_add(len).ok_or(Error::Malformed)?;
    if end > input.len() {
        return Err(Error::Malformed);
    }
    Ok((
        Tlv {
            tag,
            value: &input[head..end],
            whole: &input[..end],
        },
        &input[end..],
    ))
}

/// Sequential reader over the content of a constructed element.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Reader { rest: content }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Tag of the next element, if any.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// Reads the next element of any tag.
    pub fn any(&mut self) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = take(self.rest)?;
        self.rest = rest;
        Ok(tlv)
    }

    /// Reads the next element, which must have `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, Error> {
        if self.peek() != Some(tag) {
            return Err(Error::Malformed);
        }
        self.any()
    }

    /// Reads the next element only if it has `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Fails if elements are left over.
    pub fn finish(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Reads a non-negative INTEGER that fits `u32`.
pub fn small_uint(tlv: &Tlv) -> Result<u32, Error> {
    if tlv.tag != INTEGER {
        return Err(Error::Malformed);
    }
    match tlv.value {
        [] => Err(Error::Malformed),
        [first, ..] if first & 0x80 != 0 => Err(Error::Malformed),
        v => {
            let v = if v.len() > 1 && v[0] == 0 { &v[1..] } else { v };
            if v.len() > 4 {
                return Err(Error::Malformed);
            }
            Ok(v.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5280, Section 4.1: DER Tag Constants
    // "Tag numbers for universal ASN.1 types used in X.509 certificates"
    #[test]
    fn rfc5280_sec4_1_der_tag_constants() {
        assert_eq!(BOOLEAN, 0x01);
        assert_eq!(INTEGER, 0x02);
        assert_eq!(BIT_STRING, 0x03);
        assert_eq!(OCTET_STRING, 0x04);
        assert_eq!(OID, 0x06);
        assert_eq!(UTC_TIME, 0x17);
        assert_eq!(GENERALIZED_TIME, 0x18);
        assert_eq!(SEQUENCE, 0x30);
    }

    // ITU-T X.690, Section 8.1.3.4: Short Form Length Decoding (Positive)
    // "Short form length octets range from 0 to 127"
    #[test]
    fn rfc_x690_sec8_1_3_take_short_form_positive() {
        let input = [INTEGER, 0x03, 0x01, 0x02, 0x03];
        let (tlv, rest) = take(&input).expect("Valid short form DER TLV should succeed");
        assert_eq!(tlv.tag, INTEGER);
        assert_eq!(tlv.value, &[0x01, 0x02, 0x03]);
        assert_eq!(tlv.whole, &input[..]);
        assert!(rest.is_empty());
    }

    // ITU-T X.690, Section 8.1.3.4: Short Form Length with Trailing Octets (Positive)
    // "Parsing consumes only the bytes declared by length, returning the remainder"
    #[test]
    fn rfc_x690_sec8_1_3_take_short_form_with_rest_positive() {
        let input = [OCTET_STRING, 0x02, 0xAA, 0xBB, 0xCC, 0xDD];
        let (tlv, rest) = take(&input).expect("Valid short form with remainder should succeed");
        assert_eq!(tlv.tag, OCTET_STRING);
        assert_eq!(tlv.value, &[0xAA, 0xBB]);
        assert_eq!(tlv.whole, &[OCTET_STRING, 0x02, 0xAA, 0xBB]);
        assert_eq!(rest, &[0xCC, 0xDD]);
    }

    // ITU-T X.690, Section 8.1.3.4: Zero Length Element (Positive)
    // "Zero length element is valid in short form"
    #[test]
    fn rfc_x690_sec8_1_3_take_zero_length_positive() {
        let input = [0x05, 0x00, 0xFF];
        let (tlv, rest) = take(&input).expect("Zero length TLV should succeed");
        assert_eq!(tlv.tag, 0x05);
        assert_eq!(tlv.value, &[]);
        assert_eq!(tlv.whole, &[0x05, 0x00]);
        assert_eq!(rest, &[0xFF]);
    }

    // ITU-T X.690, Section 8.1.3.5: Long Form Length 1 Octet (Positive)
    // "Long form length bit 8 is set to 1, remaining 7 bits specify count of length octets"
    #[test]
    fn rfc_x690_sec8_1_5_take_long_form_1_octet_positive() {
        let mut input = [0u8; 131];
        input[0] = OCTET_STRING;
        input[1] = 0x81;
        input[2] = 0x80;
        for b in input[3..].iter_mut() {
            *b = 0x42;
        }
        let (tlv, rest) = take(&input).expect("Long form 1-octet length should succeed");
        assert_eq!(tlv.tag, OCTET_STRING);
        assert_eq!(tlv.value.len(), 128);
        assert_eq!(tlv.whole.len(), 131);
        assert!(rest.is_empty());
    }

    // ITU-T X.690, Section 8.1.3.5: Long Form Length 2 Octets (Positive)
        // "Long form length 2 octets allows encoding lengths up to 65535"
        #[test]
        fn rfc_x690_sec8_1_5_take_long_form_2_octets_positive() {
            let mut input = [0u8; 260];
            input[0] = SEQUENCE;
            input[1] = 0x82;
            input[2] = 0x01;
            input[3] = 0x00;
            let (tlv, rest) = take(&input).expect("Long form 2-octet length should succeed");
            assert_eq!(tlv.tag, SEQUENCE);
            assert_eq!(tlv.value.len(), 256);
            assert_eq!(tlv.whole.len(), 260);
            assert!(rest.is_empty());
        }

    // ITU-T X.690, Section 8.1.1: Empty Input (Negative)
    // "Empty input contains no tag or length octets and must fail"
    #[test]
        fn rfc_x690_sec8_1_1_take_empty_input_negative() {
            let res = take(&[]);
            assert_eq!(res.unwrap_err(), Error::Malformed);
        }

     // ITU-T X.690, Section 8.1.1: Truncated Tag Header (Negative)
     // "Input with tag but missing length octet must fail"
    #[test]
    fn rfc_x690_sec8_1_1_take_truncated_header_negative() {
        let res = take(&[INTEGER]);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1.2.4: High Tag Number Form (Negative)
    // "High-tag-number form (low 5 bits all set to 1) is not supported"
    #[test]
    fn rfc_x690_sec8_1_2_take_high_tag_number_form_negative() {
        let input = [0x1F, 0x01, 0x00]; // Tag 31 (0x1F)
        let res = take(&input);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1.3.6: Indefinite Length Form (Negative)
    // "Indefinite length form (0x80) is prohibited in DER"
    #[test]
    fn rfc_x690_sec8_1_3_take_indefinite_length_negative() {
        let input = [SEQUENCE, 0x80, 0x00, 0x00];
        let res = take(&input);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1.3.5: Long Form Count Exceeds Maximum (Negative)
    // "Length count greater than 4 octets is not supported"
    #[test]
    fn rfc_x690_sec8_1_5_take_long_form_count_exceeds_4_negative() {
        let input = [SEQUENCE, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00];
        let res = take(&input);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }
    // ITU-T X.690, Section 8.1.3.5: Truncated Length Octets (Negative)
    // "If input ends before long form length octets are complete, fail"
    #[test]
    fn rfc_x690_sec8_1_5_take_truncated_length_octets_negative() {
        let input = [SEQUENCE, 0x82, 0x01]; // declared 2 len octets, only 1 present
        let res = take(&input);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1.3: Truncated Value Octets (Negative)
    // "If value length extends beyond available input buffer, fail"
    #[test]
    fn rfc_x690_sec8_1_3_take_truncated_value_octets_negative() {
        let input = [INTEGER, 0x05, 0x01, 0x02]; // declared len 5, only 2 bytes present
        let res = take(&input);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1: Reader Construction and State Queries (Positive)
    // "Reader initialized with slice exposes is_empty and peek"
    #[test]
    fn rfc_x690_sec8_1_reader_is_empty_and_peek() {
        let content = [INTEGER, 0x01, 0x05];
        let reader = Reader::new(&content);
        assert!(!reader.is_empty());
        assert_eq!(reader.peek(), Some(INTEGER));

        let empty_reader = Reader::new(&[]);
        assert!(empty_reader.is_empty());
        assert_eq!(empty_reader.peek(), None);
    }

    // ITU-T X.690, Section 8.1: Reader Sequential Any Element Reading (Positive)
    // "Reader any consumes elements sequentially"
    #[test]
    fn rfc_x690_sec8_1_reader_any_positive() {
        let content = [INTEGER, 0x01, 0x0A, OCTET_STRING, 0x01, 0x20];
        let mut reader = Reader::new(&content);

        let tlv1 = reader.any().expect("First element should read successfully");
        assert_eq!(tlv1.tag, INTEGER);
        assert_eq!(tlv1.value, &[0x0A]);

        let tlv2 = reader.any().expect("Second element should read successfully");
        assert_eq!(tlv2.tag, OCTET_STRING);
        assert_eq!(tlv2.value, &[0x20]);

        assert!(reader.is_empty());
    }

    // ITU-T X.690, Section 8.1: Reader Expect Expected Tag (Positive)
    // "Reader expect succeeds when tag matches peek tag"
    #[test]
    fn rfc_x690_sec8_1_reader_expect_positive() {
        let content = [INTEGER, 0x01, 0x01];
        let mut reader = Reader::new(&content);
        let tlv = reader.expect(INTEGER).expect("Expect matching tag should succeed");
        assert_eq!(tlv.tag, INTEGER);
        assert_eq!(tlv.value, &[0x01]);
    }

    // ITU-T X.690, Section 8.1: Reader Expect Tag Mismatch (Negative)
    // "Reader expect fails when tag does not match next tag"
    #[test]
    fn rfc_x690_sec8_1_reader_expect_tag_mismatch_negative() {
        let content = [INTEGER, 0x01, 0x01];
        let mut reader = Reader::new(&content);
        let res = reader.expect(OCTET_STRING);
        assert_eq!(res.unwrap_err(), Error::Malformed);
    }

    // ITU-T X.690, Section 8.1: Reader Optional Present Tag (Positive)
    // "Reader optional returns Some(tlv) when tag is present"
    #[test]
    fn rfc_x690_sec8_1_reader_optional_present_positive() {
        let content = [SEQUENCE, 0x01, 0x00];
        let mut reader = Reader::new(&content);
        let res = reader.optional(SEQUENCE).expect("Optional reading existing tag should succeed");
        assert!(res.is_some());
        assert_eq!(res.unwrap().tag, SEQUENCE);
    }

    // ITU-T X.690, Section 8.1: Reader Optional Absent Tag (Positive)
    // "Reader optional returns None when tag is not next in stream"
    #[test]
    fn rfc_x690_sec8_1_reader_optional_absent_positive() {
        let content = [INTEGER, 0x01, 0x00];
        let mut reader = Reader::new(&content);
        let res = reader.optional(SEQUENCE).expect("Optional reading absent tag should return Ok(None)");
        assert!(res.is_none());
        assert_eq!(reader.peek(), Some(INTEGER));
    }

    // ITU-T X.690, Section 8.1: Reader Finish Complete (Positive)
    // "Reader finish succeeds when all bytes have been consumed"
    #[test]
    fn rfc_x690_sec8_1_reader_finish_positive() {
        let reader = Reader::new(&[]);
        assert_eq!(reader.finish(), Ok(()));
    }

    // ITU-T X.690, Section 8.1: Reader Finish Unconsumed Bytes (Negative)
    // "Reader finish fails when unconsumed bytes remain"
    #[test]
    fn rfc_x690_sec8_1_reader_finish_remaining_bytes_negative() {
        let reader = Reader::new(&[0x00]);
        assert_eq!(reader.finish(), Err(Error::Malformed));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Zero Value (Positive)
    // "INTEGER encoding of zero is 0x00"
    #[test]
    fn rfc_x690_sec8_3_small_uint_zero_positive() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[0x00],
            whole: &[INTEGER, 0x01, 0x00],
        };
        assert_eq!(small_uint(&tlv), Ok(0));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Small Positive (Positive)
    // "INTEGER encoding of non-negative values fitting u32"
    #[test]
    fn rfc_x690_sec8_3_small_uint_small_val_positive() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[0x01, 0x02],
            whole: &[INTEGER, 0x02, 0x01, 0x02],
        };
        assert_eq!(small_uint(&tlv), Ok(0x0102));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Leading Zero Padded (Positive)
    // "INTEGER with positive value MSB set requires leading 0x00 padding byte"
    #[test]
    fn rfc_x690_sec8_3_small_uint_leading_zero_padded_positive() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[0x00, 0x80, 0x00, 0x00, 0x01],
            whole: &[INTEGER, 0x05, 0x00, 0x80, 0x00, 0x00, 0x01],
        };
        assert_eq!(small_uint(&tlv), Ok(0x80000001));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Wrong Tag (Negative)
    // "small_uint fails if tag is not INTEGER"
    #[test]
    fn rfc_x690_sec8_3_small_uint_wrong_tag_negative() {
        let tlv = Tlv {
            tag: OCTET_STRING,
            value: &[0x01],
            whole: &[OCTET_STRING, 0x01, 0x01],
        };
        assert_eq!(small_uint(&tlv), Err(Error::Malformed));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Empty Value (Negative)
    // "INTEGER element with zero value octets is invalid"
    #[test]
    fn rfc_x690_sec8_3_small_uint_empty_value_negative() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[],
            whole: &[INTEGER, 0x00],
        };
        assert_eq!(small_uint(&tlv), Err(Error::Malformed));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Negative Value (Negative)
    // "Negative INTEGER (MSB bit set in first byte) is rejected by small_uint"
    #[test]
    fn rfc_x690_sec8_3_small_uint_negative_number_negative() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[0xFF],
            whole: &[INTEGER, 0x01, 0xFF],
        };
        assert_eq!(small_uint(&tlv), Err(Error::Malformed));
    }

    // ITU-T X.690, Section 8.3: Small Unsigned Integer Overflow Exceeds u32 (Negative)
    // "INTEGER value exceeding 32-bit unsigned range is rejected"
    #[test]
    fn rfc_x690_sec8_3_small_uint_overflow_negative() {
        let tlv = Tlv {
            tag: INTEGER,
            value: &[0x01, 0x00, 0x00, 0x00, 0x00],
            whole: &[INTEGER, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00],
        };
        assert_eq!(small_uint(&tlv), Err(Error::Malformed));
    }
}
