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
    pub fn doit(der: &'a [u8]) -> Result<Self, Error> {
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
