//! Conversions between Java arrays and Rust slices; no decisions here.

use ike::Error;
use jni::objects::{JByteArray, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

/// The handle is zero or closed.
pub(crate) const BAD_HANDLE: jint = -17;
/// An argument array is null, short or has the wrong size.
pub(crate) const BAD_ARG: jint = -18;
/// A JNI call failed.
pub(crate) const JNI_FAIL: jint = -19;
/// Size of the buffer for a message we build and send: more than any message
/// of `ike` (see `ike::protect::INNER_MAX`; RFC 7296, section 2.5).
pub(crate) const MESSAGE_MAX: usize = 4096;
/// `-(INVALID_KE + group)`: the peer wants another DH group
/// (RFC 7296, section 3.10.1).
pub(crate) const INVALID_KE: jint = 0x10000;
/// `-(PEER + type)`: the peer sent an error notification
/// (RFC 7296, section 3.10.1).
pub(crate) const PEER: jint = 0x20000;

/// Negative code of an error, for Java to switch on.
pub(crate) fn code(e: &Error) -> jint {
    match *e {
        Error::Wire(_) => -1,
        Error::Crypto(_) => -2,
        Error::NotOne => -3,
        Error::NotOffered => -4,
        Error::Duplicate => -5,
        Error::Missing => -6,
        Error::SpiLength => -7,
        Error::NotNarrowed => -8,
        Error::TooMany => -9,
        Error::NotReply => -10,
        Error::Attribute => -11,
        Error::BadHeader => -12,
        Error::Incomplete => -13,
        Error::AuthFailed => -14,
        Error::Unsupported => -15,
        Error::BufferTooSmall => -16,
        Error::InvalidKe(group) => -(INVALID_KE + jint::from(group)),
        Error::Peer(kind) => -(PEER + jint::from(kind)),
    }
}

/// Copies the first `len` octets of a Java array.
pub(crate) fn read(env: &JNIEnv, array: &JByteArray, len: jint) -> Option<Vec<u8>> {
    let len = usize::try_from(len).ok()?;
    let mut data = env.convert_byte_array(array).ok()?;
    if len > data.len() {
        return None;
    }
    data.truncate(len);
    Some(data)
}

/// Copies a Java array that may be `null`: `Err` for a JNI failure,
/// `Ok(None)` for `null`.
pub(crate) fn read_opt(env: &JNIEnv, array: &JByteArray) -> Result<Option<Vec<u8>>, ()> {
    if array.is_null() {
        return Ok(None);
    }
    env.convert_byte_array(array).map(Some).map_err(|_| ())
}

/// Copies a Java array of exactly 20 octets, a SHA-1 NAT detection hash
/// (RFC 7296, section 2.23).
pub(crate) fn read_hash(env: &JNIEnv, array: &JByteArray) -> Option<[u8; 20]> {
    env.convert_byte_array(array).ok()?.try_into().ok()
}

/// Runs `f` on a buffer as long as the Java array `out`, then copies the
/// result back and wipes the buffer: it may hold keys. Returns the size `f`
/// gave, or its negative code.
pub(crate) fn with_buf<F>(env: &JNIEnv, out: &JByteArray, f: F) -> jint
where
    F: FnOnce(&mut [u8]) -> Result<usize, jint>,
{
    let Ok(cap) = env.get_array_length(out) else {
        return JNI_FAIL;
    };
    let mut buf = vec![0u8; usize::try_from(cap).unwrap_or(0)];
    let result = match f(&mut buf) {
        Ok(n) => copy_back(env, out, &buf, n),
        Err(c) => c,
    };
    buf.fill(0);
    result
}

/// `with_buf` for functions of `ike`, with the code of their error.
pub(crate) fn with_out<F>(env: &JNIEnv, out: &JByteArray, f: F) -> jint
where
    F: FnOnce(&mut [u8]) -> Result<usize, Error>,
{
    with_buf(env, out, |buf| f(buf).map_err(|e| code(&e)))
}

/// Copies the first `n` octets of `buf` into the Java array.
fn copy_back(env: &JNIEnv, out: &JByteArray, buf: &[u8], n: usize) -> jint {
    let Some(done) = buf.get(..n) else {
        return code(&Error::BufferTooSmall);
    };
    let mut signed: Vec<i8> = done.iter().map(|&b| b as i8).collect();
    let copied = env.set_byte_array_region(out, 0, &signed);
    signed.fill(0);
    if copied.is_err() {
        return JNI_FAIL;
    }
    jint::try_from(n).unwrap_or(JNI_FAIL)
}

/// Copies a whole Java array; `None` for `null` or a JNI failure.
pub(crate) fn read_all(env: &JNIEnv, array: &JByteArray) -> Option<Vec<u8>> {
    if array.is_null() {
        return None;
    }
    env.convert_byte_array(array).ok()
}

/// Copies `data` to the start of `buf` and returns its size.
pub(crate) fn put(buf: &mut [u8], data: &[u8]) -> Result<usize, Error> {
    buf.get_mut(..data.len())
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(data);
    Ok(data.len())
}

/// Appends one `tag | length (2, big endian) | value` item; the value is the
/// parts joined.
pub(crate) fn push(v: &mut Vec<u8>, tag: u8, parts: &[&[u8]]) -> Result<(), Error> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let len = u16::try_from(len).map_err(|_| Error::TooMany)?;
    v.push(tag);
    v.extend_from_slice(&len.to_be_bytes());
    for part in parts {
        v.extend_from_slice(part);
    }
    Ok(())
}

/// Moves the result of a constructor behind a handle and writes the code of
/// a failure into `status[0]`: the handle, or zero.
pub(crate) fn handle_out<T>(env: &JNIEnv, status: &JIntArray, result: Result<T, jint>) -> jlong {
    let (handle, value) = match result {
        Ok(t) => (Box::into_raw(Box::new(t)) as jlong, 0),
        Err(c) => (0, c),
    };
    let _ = env.set_int_array_region(status, 0, &[value]);
    handle
}
