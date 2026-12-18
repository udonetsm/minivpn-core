//! X.509 certificate fields, RFC 5280, section 4.1 and 4.2. Only what path
//! validation and the server name check need.

use crate::der::{self, Reader, Tlv};
use crate::Error;

// Extension identifiers (RFC 5280, section 4.2.1), DER content octets.
const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];

/// Bit of keyCertSign in KeyUsage (RFC 5280, section 4.2.1.3).
const KEY_CERT_SIGN: usize = 5;

/// A parsed certificate; every slice points into the DER input.
#[derive(Debug, Clone, Copy)]
pub struct Cert<'a> {
    /// TBSCertificate with its header: the octets that are signed
    /// (RFC 5280, section 4.1.1.1).
    pub tbs: &'a [u8],
    /// signatureAlgorithm with its header (RFC 5280, section 4.1.1.2).
    pub sig_alg: &'a [u8],
    /// signatureValue without the unused-bits octet (RFC 5280,
    /// section 4.1.1.3).
    pub signature: &'a [u8],
    /// issuer Name with its header; names are compared as encoded octets,
    /// without the normalization of RFC 5280, section 7.1.
    pub issuer: &'a [u8],
    /// subject Name with its header.
    pub subject: &'a [u8],
    /// SubjectPublicKeyInfo with its header (RFC 5280, section 4.1.2.7).
    pub spki: &'a [u8],
    /// notBefore, seconds since 1970-01-01T00:00:00Z (section 4.1.2.5).
    pub not_before: i64,
    /// notAfter, same unit.
    pub not_after: i64,
    /// Content of the extensions sequence, empty for none.
    extensions: &'a [u8],
}

/// One extension (RFC 5280, section 4.1.2.9).
#[derive(Debug, Clone, Copy)]
struct Extension<'a> {
    id: &'a [u8],
    critical: bool,
    /// Content of extnValue.
    value: &'a [u8],
}

/// Decoded basicConstraints (RFC 5280, section 4.2.1.9).
#[derive(Debug, Clone, Copy)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u32>,
}

impl<'a> Cert<'a> {
    /// Parses one DER certificate (RFC 5280, section 4.1). Trailing octets
    /// are `Malformed`.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let (cert, rest) = der::take(der)?;
        if cert.tag != der::SEQUENCE || !rest.is_empty() {
            return Err(Error::Malformed);
        }
        let mut outer = Reader::new(cert.value);
        let tbs = outer.expect(der::SEQUENCE)?;
        let sig_alg = outer.expect(der::SEQUENCE)?;
        let bits = outer.expect(der::BIT_STRING)?;
        outer.finish()?;
        // A signature is whole octets (RFC 5280, section 4.1.1.3).
        let signature = match bits.value {
            [0, sig @ ..] => sig,
            _ => return Err(Error::Malformed),
        };

        let mut t = Reader::new(tbs.value);
        // version [0] EXPLICIT, default v1 (section 4.1.2.1).
        let version = match t.optional(0xa0)? {
            Some(v) => {
                let (n, rest) = der::take(v.value)?;
                if !rest.is_empty() {
                    return Err(Error::Malformed);
                }
                der::small_uint(&n)? + 1
            }
            None => 1,
        };
        t.expect(der::INTEGER)?;
        // The two algorithm fields must be equal (section 4.1.1.2).
        if t.expect(der::SEQUENCE)?.whole != sig_alg.whole {
            return Err(Error::Malformed);
        }
        let issuer = t.expect(der::SEQUENCE)?;
        let validity = t.expect(der::SEQUENCE)?;
        let subject = t.expect(der::SEQUENCE)?;
        let spki = t.expect(der::SEQUENCE)?;
        // Unique identifiers are not used (section 4.1.2.8).
        t.optional(0x81)?;
        t.optional(0x82)?;
        // extensions [3] EXPLICIT, v3 only (section 4.1.2.9).
        let extensions: &[u8] = match t.optional(0xa3)? {
            Some(e) if version == 3 => {
                let (seq, rest) = der::take(e.value)?;
                if seq.tag != der::SEQUENCE || !rest.is_empty() {
                    return Err(Error::Malformed);
                }
                seq.value
            }
            Some(_) => return Err(Error::Malformed),
            None => &[],
        };
        t.finish()?;

        let mut v = Reader::new(validity.value);
        let not_before = time(&v.any()?)?;
        let not_after = time(&v.any()?)?;
        v.finish()?;

        Ok(Cert {
            tbs: tbs.whole,
            sig_alg: sig_alg.whole,
            signature,
            issuer: issuer.whole,
            subject: subject.whole,
            spki: spki.whole,
            not_before,
            not_after,
            extensions,
        })
    }

    /// Checks the validity period against `now` (RFC 5280, section 6.1.3).
    pub fn check_time(&self, now: i64) -> Result<(), Error> {
        if now < self.not_before {
            Err(Error::NotYetValid)
        } else if now > self.not_after {
            Err(Error::Expired)
        } else {
            Ok(())
        }
    }

    /// Rejects a critical extension that is not understood
    /// (RFC 5280, section 4.2).
    pub fn check_critical(&self) -> Result<(), Error> {
        for ext in self.extensions() {
            let ext = ext?;
            let known = [
                SUBJECT_KEY_ID,
                KEY_USAGE,
                SUBJECT_ALT_NAME,
                BASIC_CONSTRAINTS,
                AUTHORITY_KEY_ID,
                EXT_KEY_USAGE,
            ];
            if ext.critical && !known.contains(&ext.id) {
                return Err(Error::UnsupportedCritical);
            }
        }
        Ok(())
    }

    /// basicConstraints, `None` if absent (RFC 5280, section 4.2.1.9).
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, Error> {
        let Some(ext) = self.find(BASIC_CONSTRAINTS)? else {
            return Ok(None);
        };
        let (seq, rest) = der::take(ext.value)?;
        if seq.tag != der::SEQUENCE || !rest.is_empty() {
            return Err(Error::Malformed);
        }
        let mut r = Reader::new(seq.value);
        let ca = match r.optional(der::BOOLEAN)? {
            Some(b) => b.value.first().is_some_and(|&v| v != 0),
            None => false,
        };
        let path_len = match r.optional(der::INTEGER)? {
            Some(n) => Some(der::small_uint(&n)?),
            None => None,
        };
        r.finish()?;
        Ok(Some(BasicConstraints { ca, path_len }))
    }

    /// True if keyUsage is absent or allows signing certificates
    /// (RFC 5280, sections 4.2.1.3 and 6.1.4 (n)).
    pub fn may_sign_certs(&self) -> Result<bool, Error> {
        let Some(ext) = self.find(KEY_USAGE)? else {
            return Ok(true);
        };
        let (bits, rest) = der::take(ext.value)?;
        if bits.tag != der::BIT_STRING || !rest.is_empty() {
            return Err(Error::Malformed);
        }
        // The first octet counts the unused bits; bit 0 is the most
        // significant bit of the next octet.
        let [_, flags @ ..] = bits.value else {
            return Err(Error::Malformed);
        };
        Ok(flags
            .get(KEY_CERT_SIGN / 8)
            .is_some_and(|b| b >> (7 - KEY_CERT_SIGN % 8) & 1 == 1))
    }

    /// Content of subjectAltName, `None` if absent
    /// (RFC 5280, section 4.2.1.6).
    pub fn alt_names(&self) -> Result<Option<Reader<'a>>, Error> {
        let Some(ext) = self.find(SUBJECT_ALT_NAME)? else {
            return Ok(None);
        };
        let (seq, rest) = der::take(ext.value)?;
        if seq.tag != der::SEQUENCE || !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Some(Reader::new(seq.value)))
    }

    fn find(&self, id: &[u8]) -> Result<Option<Extension<'a>>, Error> {
        for ext in self.extensions() {
            let ext = ext?;
            if ext.id == id {
                return Ok(Some(ext));
            }
        }
        Ok(None)
    }

    fn extensions(&self) -> Extensions<'a> {
        Extensions {
            reader: Reader::new(self.extensions),
        }
    }
}

/// Iterator over the extensions; it ends after the first error.
struct Extensions<'a> {
    reader: Reader<'a>,
}

impl<'a> Iterator for Extensions<'a> {
    type Item = Result<Extension<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        let item = self.read();
        if item.is_err() {
            self.reader = Reader::new(&[]);
        }
        Some(item)
    }
}

impl<'a> Extensions<'a> {
    /// Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue }
    /// (RFC 5280, section 4.1.2.9).
    fn read(&mut self) -> Result<Extension<'a>, Error> {
        let seq = self.reader.expect(der::SEQUENCE)?;
        let mut r = Reader::new(seq.value);
        let id = r.expect(der::OID)?.value;
        let critical = match r.optional(der::BOOLEAN)? {
            Some(b) => b.value.first().is_some_and(|&v| v != 0),
            None => false,
        };
        let value = r.expect(der::OCTET_STRING)?.value;
        r.finish()?;
        Ok(Extension {
            id,
            critical,
            value,
        })
    }
}

/// UTCTime or GeneralizedTime in the form RFC 5280, section 4.1.2.5 requires
/// (`Z`, seconds present), as seconds since the Unix epoch.
fn time(tlv: &Tlv) -> Result<i64, Error> {
    let (year, rest) = match (tlv.tag, tlv.value) {
        // Two-digit years: 50..99 are 19xx, 00..49 are 20xx (section 4.1.2.5.1).
        (der::UTC_TIME, v) if v.len() == 13 => {
            let yy = digits(&v[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &v[2..])
        }
        (der::GENERALIZED_TIME, v) if v.len() == 15 => (digits(&v[..4])?, &v[4..]),
        _ => return Err(Error::Malformed),
    };
    if rest[10] != b'Z' {
        return Err(Error::Malformed);
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let (hour, minute, second) = (
        digits(&rest[4..6])?,
        digits(&rest[6..8])?,
        digits(&rest[8..10])?,
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(Error::Malformed);
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn digits(s: &[u8]) -> Result<i64, Error> {
    s.iter().try_fold(0i64, |n, &b| {
        if b.is_ascii_digit() {
            Ok(n * 10 + i64::from(b - b'0'))
        } else {
            Err(Error::Malformed)
        }
    })
}

/// Days from 1970-01-01 to a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn enc_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() <= 255 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn make_cert_der(
        v3: bool,
        sig_alg_tbs: &[u8],
        sig_alg_outer: &[u8],
        not_before: &[u8],
        not_after: &[u8],
        extensions: &[u8],
        sig_bits: &[u8],
    ) -> Vec<u8> {
        let sig_alg_tbs_tlv = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_tbs));
        let sig_alg_outer_tlv = enc_tlv(0x30, &enc_tlv(0x06, sig_alg_outer));
        let serial = enc_tlv(0x02, &[0x01]);
        let issuer = enc_tlv(0x30, &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"Issuer").as_slice()].concat())));
        let subject = enc_tlv(0x30, &enc_tlv(0x31, &enc_tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, 0x03], enc_tlv(0x0c, b"Subject").as_slice()].concat())));
        let validity = enc_tlv(0x30, &[enc_tlv(0x17, not_before), enc_tlv(0x17, not_after)].concat());
        let spki = enc_tlv(0x30, &[sig_alg_tbs_tlv.clone(), enc_tlv(0x03, &[0x00, 0x01, 0x02])].concat());

        let mut tbs_parts = Vec::new();
        if v3 {
            tbs_parts.extend_from_slice(&enc_tlv(0xa0, &enc_tlv(0x02, &[0x02])));
        }
        tbs_parts.extend_from_slice(&serial);
        tbs_parts.extend_from_slice(&sig_alg_tbs_tlv);
        tbs_parts.extend_from_slice(&issuer);
        tbs_parts.extend_from_slice(&validity);
        tbs_parts.extend_from_slice(&subject);
        tbs_parts.extend_from_slice(&spki);

        if !extensions.is_empty() {
            tbs_parts.extend_from_slice(&enc_tlv(0xa3, &enc_tlv(0x30, extensions)));
        }

        let tbs = enc_tlv(0x30, &tbs_parts);
        let sig = enc_tlv(0x03, sig_bits);
        enc_tlv(0x30, &[tbs, sig_alg_outer_tlv, sig].concat())
    }

    #[test]
    fn rfc5280_sec4_2_1_constants_check() {
        // RFC 5280, Section 4.2.1: Verify standard extension OID values and KeyUsage bit
        assert_eq!(SUBJECT_KEY_ID, &[0x55, 0x1d, 0x0e]);
        assert_eq!(KEY_USAGE, &[0x55, 0x1d, 0x0f]);
        assert_eq!(SUBJECT_ALT_NAME, &[0x55, 0x1d, 0x11]);
        assert_eq!(BASIC_CONSTRAINTS, &[0x55, 0x1d, 0x13]);
        assert_eq!(AUTHORITY_KEY_ID, &[0x55, 0x1d, 0x23]);
        assert_eq!(EXT_KEY_USAGE, &[0x55, 0x1d, 0x25]);
        assert_eq!(KEY_CERT_SIGN, 5);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_digits_positive() {
        // RFC 5280, Section 4.1.2.5: Parse valid ASCII digit string to integer
        assert_eq!(digits(b"2023").unwrap(), 2023);
        assert_eq!(digits(b"0").unwrap(), 0);
        assert_eq!(digits(b"09").unwrap(), 9);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_digits_non_digit_negative() {
        // RFC 5280, Section 4.1.2.5: Non-digit ASCII character causes Malformed error
        assert_eq!(digits(b"20a3"), Err(Error::Malformed));
        assert_eq!(digits(b"12 34"), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_5_days_from_civil_epoch_positive() {
        // RFC 5280, Section 4.1.2.5: 1970-01-01 is Unix epoch 0 days
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1970, 1, 2), 1);
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_days_from_civil_leap_year_positive() {
        // RFC 5280, Section 4.1.2.5: Leap year calculations (2000 is leap year, 1900 is not)
        let leap2000 = days_from_civil(2000, 3, 1) - days_from_civil(2000, 2, 28);
        assert_eq!(leap2000, 2); // Includes Feb 29

        let non_leap1900 = days_from_civil(1900, 3, 1) - days_from_civil(1900, 2, 28);
        assert_eq!(non_leap1900, 1);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_utctime_19xx_positive() {
        // RFC 5280, Section 4.1.2.5.1: YY >= 50 interpreted as 19YY
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"991231235959Z",
            whole: b"",
        };
        // 1999-12-31T23:59:59Z -> 946684799 Unix timestamp
        let t = time(&tlv).unwrap();
        assert_eq!(t, 946684799);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_utctime_20xx_positive() {
        // RFC 5280, Section 4.1.2.5.1: YY < 50 interpreted as 20YY
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"230101000000Z",
            whole: b"",
        };
        // 2023-01-01T00:00:00Z -> 1672531200 Unix timestamp
        let t = time(&tlv).unwrap();
        assert_eq!(t, 1672531200);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_generalizedtime_positive() {
        // RFC 5280, Section 4.1.2.5.2: GeneralizedTime YYYYMMDDHHMMSSZ
        let tlv = der::Tlv {
            tag: der::GENERALIZED_TIME,
            value: b"20380119031407Z",
            whole: b"",
        };
        // 2038-01-19T03:14:07Z -> 2147483647
        let t = time(&tlv).unwrap();
        assert_eq!(t, 2147483647);
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_malformed_length_negative() {
        // RFC 5280, Section 4.1.2.5: Invalid string length returns Malformed
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"2301010000Z", // truncated seconds
            whole: b"",
        };
        assert_eq!(time(&tlv), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_no_z_suffix_negative() {
        // RFC 5280, Section 4.1.2.5: Time MUST end with 'Z'
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"230101000000X",
            whole: b"",
        };
        assert_eq!(time(&tlv), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_out_of_range_month_negative() {
        // RFC 5280, Section 4.1.2.5: Month 13 is out of range
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"231301000000Z",
            whole: b"",
        };
        assert_eq!(time(&tlv), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_out_of_range_day_negative() {
        // RFC 5280, Section 4.1.2.5: Day 32 is out of range
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"230132000000Z",
            whole: b"",
        };
        assert_eq!(time(&tlv), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_5_time_out_of_range_hour_negative() {
        // RFC 5280, Section 4.1.2.5: Hour 24 is out of range
        let tlv = der::Tlv {
            tag: der::UTC_TIME,
            value: b"230101240000Z",
            whole: b"",
        };
        assert_eq!(time(&tlv), Err(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec6_1_3_check_time_valid_positive() {
        // RFC 5280, Section 6.1.3: Validity range check
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z", // 2020-01-01 -> 1577836800
            b"300101000000Z", // 2030-01-01 -> 1893456000
            &[],
            &[0x00, 0x11, 0x22],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_time(1600000000), Ok(()));
    }

    #[test]
    fn rfc5280_sec6_1_3_check_time_not_yet_valid_negative() {
        // RFC 5280, Section 6.1.3: Current time before notBefore -> NotYetValid
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"250101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x11, 0x22],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_time(1600000000), Err(Error::NotYetValid));
    }

    #[test]
    fn rfc5280_sec6_1_3_check_time_expired_negative() {
        // RFC 5280, Section 6.1.3: Current time after notAfter -> Expired
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"100101000000Z",
            b"200101000000Z",
            &[],
            &[0x00, 0x11, 0x22],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_time(1600000000), Err(Error::Expired));
    }

    #[test]
    fn rfc5280_sec4_1_parse_valid_v1_cert_positive() {
        // RFC 5280, Section 4.1: Parse valid v1 certificate
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01, 0x02, 0x03],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.signature, &[0x01, 0x02, 0x03]);
        assert_eq!(cert.not_before, 1577836800);
        assert_eq!(cert.not_after, 1893456000);
    }

    #[test]
    fn rfc5280_sec4_1_parse_valid_v3_cert_positive() {
        // RFC 5280, Section 4.1: Parse valid v3 certificate with extensions
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let san_val = enc_tlv(0x30, &enc_tlv(0x82, b"example.com"));
        let ext_san = enc_tlv(0x30, &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, &san_val)].concat());

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_san,
            &[0x00, 0xaa, 0xbb],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.signature, &[0xaa, 0xbb]);
        assert!(cert.alt_names().unwrap().is_some());
    }

    #[test]
    fn rfc5280_sec4_1_parse_not_sequence_negative() {
        // RFC 5280, Section 4.1: Input not starting with SEQUENCE tag is Malformed
        let der = [0x02, 0x01, 0x01]; // INTEGER tag
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_parse_trailing_octets_negative() {
        // RFC 5280, Section 4.1: Trailing octets after certificate SEQUENCE is Malformed
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let mut der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01],
        );
        der.push(0x00); // trailing byte
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_1_2_parse_sig_alg_mismatch_negative() {
        // RFC 5280, Section 4.1.1.2: Signature algorithms in TBS and outer must match
        let oid1 = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]; // sha256
        let oid2 = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]; // sha1
        let der = make_cert_der(
            false,
            oid1,
            oid2,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01],
        );
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_1_3_parse_invalid_signature_bits_negative() {
        // RFC 5280, Section 4.1.1.3: BIT STRING leading unused-bits octet must be 0x00
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x01, 0x01], // leading unused-bits byte non-zero
        );
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_9_parse_extensions_in_v1_negative() {
        // RFC 5280, Section 4.1.2.9: Extensions field MUST only appear if version is 3
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ext_san = enc_tlv(0x30, &[enc_tlv(0x06, &[0x55, 0x1d, 0x11]), enc_tlv(0x04, &[0x30, 0x00])].concat());
        let der = make_cert_der(
            false, // v1 certificate
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_san, // extensions attached
            &[0x00, 0x01],
        );
        assert_eq!(Cert::parse(&der).err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_2_check_critical_known_extension_positive() {
        // RFC 5280, Section 4.2: Known extension with critical = true is accepted
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let bc_val = enc_tlv(0x30, &enc_tlv(0x01, &[0xff]));
        let ext_bc_critical = enc_tlv(
            0x30,
            &[enc_tlv(0x06, BASIC_CONSTRAINTS), enc_tlv(0x01, &[0xff]), enc_tlv(0x04, &bc_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_bc_critical,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_critical(), Ok(()));
    }

    #[test]
    fn rfc5280_sec4_2_check_critical_unknown_critical_negative() {
        // RFC 5280, Section 4.2: Unrecognized critical extension returns UnsupportedCritical
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let unknown_oid = &[0x55, 0x1d, 0x99];
        let ext_unknown_critical = enc_tlv(
            0x30,
            &[enc_tlv(0x06, unknown_oid), enc_tlv(0x01, &[0xff]), enc_tlv(0x04, &[0x01])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_unknown_critical,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_critical(), Err(Error::UnsupportedCritical));
    }

    #[test]
    fn rfc5280_sec4_2_check_critical_unknown_noncritical_positive() {
        // RFC 5280, Section 4.2: Unrecognized non-critical extension is ignored
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let unknown_oid = &[0x55, 0x1d, 0x99];
        // critical is omitted (DEFAULT FALSE)
        let ext_unknown = enc_tlv(
            0x30,
            &[enc_tlv(0x06, unknown_oid), enc_tlv(0x04, &[0x01])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_unknown,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.check_critical(), Ok(()));
    }

    #[test]
    fn rfc5280_sec4_2_1_9_basic_constraints_absent_positive() {
        // RFC 5280, Section 4.2.1.9: Absent basicConstraints returns Ok(None)
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert!(cert.basic_constraints().unwrap().is_none());    }

    #[test]
    fn rfc5280_sec4_2_1_9_basic_constraints_ca_true_pathlen_positive() {
        // RFC 5280, Section 4.2.1.9: basicConstraints cA=true, pathLenConstraint=2
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let bc_val = enc_tlv(0x30, &[enc_tlv(0x01, &[0xff]), enc_tlv(0x02, &[0x02])].concat());
        let ext_bc = enc_tlv(
            0x30,
            &[enc_tlv(0x06, BASIC_CONSTRAINTS), enc_tlv(0x04, &bc_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_bc,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert_eq!(bc.ca, true);
        assert_eq!(bc.path_len, Some(2));
    }

    #[test]
    fn rfc5280_sec4_2_1_9_basic_constraints_ca_false_positive() {
        // RFC 5280, Section 4.2.1.9: basicConstraints cA=false
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let bc_val = enc_tlv(0x30, &enc_tlv(0x01, &[0x00]));
        let ext_bc = enc_tlv(
            0x30,
            &[enc_tlv(0x06, BASIC_CONSTRAINTS), enc_tlv(0x04, &bc_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_bc,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        let bc = cert.basic_constraints().unwrap().unwrap();
        assert_eq!(bc.ca, false);
        assert_eq!(bc.path_len, None);
    }

    #[test]
    fn rfc5280_sec4_2_1_9_basic_constraints_malformed_negative() {
        // RFC 5280, Section 4.2.1.9: Non-SEQUENCE extnValue returns Malformed
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ext_bc = enc_tlv(
            0x30,
            &[enc_tlv(0x06, BASIC_CONSTRAINTS), enc_tlv(0x04, &[0x01, 0x01])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_bc,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.basic_constraints().err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_2_1_3_may_sign_certs_absent_positive() {
        // RFC 5280, Section 4.2.1.3: Absent keyUsage allows certificate signing
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.may_sign_certs().unwrap(), true);
    }

    #[test]
    fn rfc5280_sec4_2_1_3_may_sign_certs_key_cert_sign_set_positive() {
        // RFC 5280, Section 4.2.1.3: keyUsage with keyCertSign (bit 5) set
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ku_val = enc_tlv(0x03, &[0x02, 0x04]); // 0x04 has bit 5 set
        let ext_ku = enc_tlv(
            0x30,
            &[enc_tlv(0x06, KEY_USAGE), enc_tlv(0x04, &ku_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_ku,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.may_sign_certs().unwrap(), true);
    }

    #[test]
    fn rfc5280_sec4_2_1_3_may_sign_certs_key_cert_sign_unset_negative() {
        // RFC 5280, Section 4.2.1.3: keyUsage present but keyCertSign (bit 5) unset
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ku_val = enc_tlv(0x03, &[0x07, 0x80]); // digitalSignature only (bit 0)
        let ext_ku = enc_tlv(
            0x30,
            &[enc_tlv(0x06, KEY_USAGE), enc_tlv(0x04, &ku_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_ku,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.may_sign_certs().unwrap(), false);
    }

    #[test]
    fn rfc5280_sec4_2_1_3_may_sign_certs_malformed_negative() {
        // RFC 5280, Section 4.2.1.3: Non-BIT_STRING keyUsage content is Malformed
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ext_ku = enc_tlv(
            0x30,
            &[enc_tlv(0x06, KEY_USAGE), enc_tlv(0x04, &[0x02, 0x01, 0x04])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_ku,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.may_sign_certs().err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_2_1_6_alt_names_absent_positive() {
        // RFC 5280, Section 4.2.1.6: Absent subjectAltName returns Ok(None)
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let der = make_cert_der(
            false,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &[],
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert!(cert.alt_names().unwrap().is_none());
    }

    #[test]
    fn rfc5280_sec4_2_1_6_alt_names_present_positive() {
        // RFC 5280, Section 4.2.1.6: Present subjectAltName returns Reader over sequence
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let san_val = enc_tlv(0x30, &enc_tlv(0x82, b"test.example.com"));
        let ext_san = enc_tlv(
            0x30,
            &[enc_tlv(0x06, SUBJECT_ALT_NAME), enc_tlv(0x04, &san_val)].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_san,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        let mut r = cert.alt_names().unwrap().unwrap();
        let tag_val = r.any().unwrap();
        assert_eq!(tag_val.tag, 0x82);
        assert_eq!(tag_val.value, b"test.example.com");
    }

    #[test]
    fn rfc5280_sec4_2_1_6_alt_names_malformed_negative() {
        // RFC 5280, Section 4.2.1.6: Non-SEQUENCE subjectAltName content returns Malformed
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ext_san = enc_tlv(
            0x30,
            &[enc_tlv(0x06, SUBJECT_ALT_NAME), enc_tlv(0x04, &[0x04, 0x02, 0x00, 0x00])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_san,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert_eq!(cert.alt_names().err(), Some(Error::Malformed));
    }

    #[test]
    fn rfc5280_sec4_1_2_9_find_and_extensions_private_helpers() {
        // RFC 5280, Section 4.1.2.9: Internal find and Extensions iterator unit test
        let rsa_oid = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let ext_bc = enc_tlv(
            0x30,
            &[enc_tlv(0x06, BASIC_CONSTRAINTS), enc_tlv(0x04, &[0x30, 0x00])].concat(),
        );

        let der = make_cert_der(
            true,
            rsa_oid,
            rsa_oid,
            b"200101000000Z",
            b"300101000000Z",
            &ext_bc,
            &[0x00, 0x01],
        );
        let cert = Cert::parse(&der).unwrap();
        assert!(cert.find(BASIC_CONSTRAINTS).unwrap().is_some());
        assert!(cert.find(KEY_USAGE).unwrap().is_none());

        let mut count = 0;
        for item in cert.extensions() {
            assert!(item.is_ok());
            count += 1;
        }
        assert_eq!(count, 1);
    }
}
