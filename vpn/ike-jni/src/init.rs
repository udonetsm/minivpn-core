//! IKE_SA_INIT of the initiator (RFC 7296, sections 1.2 and 2.6): the JNI
//! face of `ike::init`.

use ike::auth::Handshake;
use ike::init::{Init, Params};
use ike::Error;
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{
    code, handle_out, read, read_hash, read_opt, with_out, BAD_ARG, BAD_HANDLE, JNI_FAIL,
};
use crate::rng::Os;

/// Borrows the `Init` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeInitNew` and is not yet closed.
unsafe fn init<'a>(handle: jlong) -> Option<&'a Init> {
    (handle as *const Init).as_ref()
}

/// Draws SPI, nonce and DH value (RFC 7296, sections 2.6, 2.10, 2.12).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitNew(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    Box::into_raw(Box::new(Init::new(&mut Os))) as jlong
}

/// Writes our 8 octet SPI into `out` (RFC 7296, section 3.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitSpi(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of the crate.
    let Some(init) = (unsafe { init(handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| {
        let spi = init.spi_i();
        buf.get_mut(..spi.len())
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(spi);
        Ok(spi.len())
    })
}

/// Writes the request into `out`: RealMessage1 of AUTH (RFC 7296,
/// section 2.15). `cookie` and `signatureHashes` may be `null`; the NAT
/// hashes are 20 octets each (section 2.23).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    cookie: JByteArray,
    nat_source: JByteArray,
    nat_destination: JByteArray,
    signature_hashes: JByteArray,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of the crate.
    let Some(init) = (unsafe { init(handle) }) else {
        return BAD_HANDLE;
    };
    let (Ok(cookie), Ok(hashes)) = (read_opt(&env, &cookie), read_opt(&env, &signature_hashes))
    else {
        return BAD_ARG;
    };
    let (Some(source), Some(destination)) = (
        read_hash(&env, &nat_source),
        read_hash(&env, &nat_destination),
    ) else {
        return BAD_ARG;
    };
    let params = Params {
        cookie: cookie.as_deref(),
        nat_source: &source,
        nat_destination: &destination,
        signature_hashes: hashes.as_deref(),
    };
    with_out(&env, &out, |buf| init.request(&params, buf))
}

/// Writes the COOKIE of a response into `out` and returns its size; zero if
/// the responder asks for none (RFC 7296, section 2.6).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitCookie(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of the crate.
    let Some(init) = (unsafe { init(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| match init.cookie(&message)? {
        Some(cookie) => {
            buf.get_mut(..cookie.len())
                .ok_or(Error::BufferTooSmall)?
                .copy_from_slice(cookie);
            Ok(cookie.len())
        }
        None => Ok(0),
    })
}

/// Reads the response and returns a `Handshake` handle, or zero with the
/// code in `status[0]` (RFC 7296, sections 1.2 and 2.14). A COOKIE is
/// `-(PEER + 16390)`: ask `nativeInitCookie`; the wanted group of an
/// INVALID_KE_PAYLOAD is in the code (section 3.10.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitResponse(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    status: JIntArray,
) -> jlong {
    let result = || -> Result<Handshake, jint> {
        // SAFETY: see the contract of the crate.
        let init = unsafe { init(handle) }.ok_or(BAD_HANDLE)?;
        let message = read(&env, &message, len).ok_or(BAD_ARG)?;
        init.response(&message).map_err(|e| code(&e))
    };
    handle_out(&env, &status, result())
}

/// Frees an `Init`; zero is ignored.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeInitNew` and is closed once.
        drop(unsafe { Box::from_raw(handle as *mut Init) });
    }
}

/// Copies the NAT detection hashes of a response into `source` and
/// `destination` (20 octets each) and returns a mask: bit 0 the source hash
/// is there, bit 1 the destination hash is there; a notification of another
/// size counts as absent (RFC 7296, section 2.23). Compare them with
/// `nativeNatHash` and `nativeNatSame`.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInitNatHashes(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    source: JByteArray,
    destination: JByteArray,
) -> jint {
    // SAFETY: see the contract of `init`.
    let Some(init) = (unsafe { init(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    let (src, dst) = match init.nat_hashes(&message) {
        Ok(hashes) => hashes,
        Err(e) => return code(&e),
    };
    let mut mask = 0;
    for (bit, hash, array) in [(1, src, &source), (2, dst, &destination)] {
        if let Some(hash) = hash.filter(|h| h.len() == 20) {
            let signed: Vec<i8> = hash.iter().map(|&b| b as i8).collect();
            if env.set_byte_array_region(array, 0, &signed).is_err() {
                return JNI_FAIL;
            }
            mask |= bit;
        }
    }
    mask
}
