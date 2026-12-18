//! Certificate and Certificate Request payload bodies, RFC 7296,
//! sections 3.6 and 3.7. Certificates are not parsed here.

use crate::Error;

/// Payload type of Certificate (RFC 7296, section 3.6).
pub const PAYLOAD: u8 = 37;
/// Payload type of Certificate Request (RFC 7296, section 3.7).
pub const PAYLOAD_REQUEST: u8 = 38;

// Certificate Encodings (RFC 7296, section 3.6).
pub const X509_SIGNATURE: u8 = 4;
pub const CRL: u8 = 6;
pub const HASH_AND_URL: u8 = 11;
pub const HASH_AND_URL_BUNDLE: u8 = 12;

/// SHA-1 hash of a Subject Public Key Info (RFC 7296, section 3.7).
pub const AUTHORITY_LEN: usize = 20;

/// Cert Encoding octet (RFC 7296, sections 3.6 and 3.7).
const FIXED_LEN: usize = 1;

/// Fields of a CERT body (RFC 7296, section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cert<'a> {
    /// Certificate Encoding (RFC 7296, section 3.6).
    pub encoding: u8,
    /// Certificate Data; DER for `X509_SIGNATURE` (RFC 7296, section 3.6).
    pub data: &'a [u8],
}

impl<'a> Cert<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.6).
    /// Empty Certificate Data is `Malformed`.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        match body {
            [encoding, data @ ..] if !data.is_empty() => Ok(Cert {
                encoding: *encoding,
                data,
            }),
            _ => Err(Error::Malformed),
        }
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.6).
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.data.is_empty() {
            return Err(Error::Malformed);
        }
        put(self.encoding, self.data, out)
    }
}

/// Fields of a CERTREQ body (RFC 7296, section 3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertRequest<'a> {
    /// Cert Encoding (RFC 7296, section 3.7).
    pub encoding: u8,
    /// Certification Authority. For X.509 encodings it is a list of
    /// `AUTHORITY_LEN` hashes, read with `chunks_exact` (section 3.7).
    pub authorities: &'a [u8],
}

impl<'a> CertRequest<'a> {
    /// Parses a body without the generic header (RFC 7296, section 3.7).
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let [encoding, authorities @ ..] = body else {
            return Err(Error::Malformed);
        };
        let request = CertRequest {
            encoding: *encoding,
            authorities,
        };
        request.check()?;
        Ok(request)
    }

    /// Writes the body into `out` and returns its size
    /// (RFC 7296, section 3.7).
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.check()?;
        put(self.encoding, self.authorities, out)
    }

    /// X.509 hashes are concatenated with no other formatting; other
    /// encodings are not defined and pass as is (RFC 7296, section 3.7).
    fn check(&self) -> Result<(), Error> {
        let x509 = matches!(
            self.encoding,
            X509_SIGNATURE | HASH_AND_URL | HASH_AND_URL_BUNDLE
        );
        if x509 && !self.authorities.len().is_multiple_of(AUTHORITY_LEN) {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

/// Common layout of both bodies (RFC 7296, sections 3.6 and 3.7).
fn put(encoding: u8, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let len = data
        .len()
        .checked_add(FIXED_LEN)
        .ok_or(Error::BufferTooSmall)?;
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    out[0] = encoding;
    out[FIXED_LEN..].copy_from_slice(data);
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7296_sec3_6_private_fixed_len_constant() {
        // RFC 7296, Section 3.6: Fixed length header byte for Cert Encoding is 1 octet
        assert_eq!(FIXED_LEN, 1);
    }

    #[test]
    fn rfc7296_sec3_6_private_put_helper_success() {
        // Test put helper writes encoding and data correctly
        let mut buf = [0u8; 8];
        let len = put(4, &[1, 2, 3], &mut buf).expect("put MUST succeed");
        assert_eq!(len, 4);
        assert_eq!(&buf[..4], &[4, 1, 2, 3]);
    }

    #[test]
    fn rfc7296_sec3_6_private_put_helper_buffer_too_small() {
        // Test put helper returns BufferTooSmall when buffer is insufficient
        let mut buf = [0u8; 3];
        let err = put(4, &[1, 2, 3], &mut buf).expect_err("put MUST return BufferTooSmall");
        assert_eq!(err, Error::BufferTooSmall);
    }

    #[test]
    fn rfc7296_sec3_7_private_certreq_check_valid_x509() {
        // Test internal check method for valid X.509 authority length
        let req = CertRequest {
            encoding: X509_SIGNATURE,
            authorities: &[0u8; 20],
        };
        assert_eq!(req.check(), Ok(()));
    }

    #[test]
    fn rfc7296_sec3_7_private_certreq_check_invalid_x509_len() {
        // Test internal check method rejects non-multiple of 20 for X.509 signature
        let req = CertRequest {
            encoding: X509_SIGNATURE,
            authorities: &[0u8; 15],
        };
        assert_eq!(req.check(), Err(Error::Malformed));
    }
}
