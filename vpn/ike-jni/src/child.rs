//! Rekey of a Child SA with CREATE_CHILD_SA (RFC 7296, sections 1.3.3 and
//! 2.8), as the initiator and as the responder: the JNI face of
//! `ike::child`.
//!
//! A Child SA is packed as: ESP Encryption id (2), key bits (2), Integrity
//! id (2), outbound SPI (4), inbound SPI (4), octets of one direction `n`
//! (1), outbound keys (`n`), inbound keys (`n`); numbers big endian
//! (RFC 7296, sections 2.17 and 3.3.2). The keys are for `esp-jni`.
//!
//! Result of `nativeChildRespond`: created (1), response length (2, big
//! endian), the response, then, if created is 1, the outbound SPI of the SA
//! that stops (4, RFC 7296, section 1.3.3) and the new Child SA.

use ike::child::{self, ChildRekey, ChildSa};
use ike::protect;
use ike::Error;
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{handle_out, put, read, read_all, with_out, BAD_ARG, BAD_HANDLE, MESSAGE_MAX};
use crate::rng::Os;
use crate::sa::sa;

/// Borrows the `ChildRekey` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeChildRekeyNew` and is not yet
/// closed; Java makes no concurrent call with it.
unsafe fn rekey<'a>(handle: jlong) -> Option<&'a mut ChildRekey> {
    (handle as *mut ChildRekey).as_mut()
}

/// Appends a Child SA in the layout of the module comment. The caller wipes
/// `v` and the SA.
pub(crate) fn pack(v: &mut Vec<u8>, child: &ChildSa) -> Result<(), Error> {
    let (keys_out, keys_in) = (child.keymat_out(), child.keymat_in());
    let half = u8::try_from(keys_out.len()).map_err(|_| Error::TooMany)?;
    let cipher = child.cipher();
    v.extend_from_slice(&cipher.encr.to_be_bytes());
    v.extend_from_slice(&cipher.key_bits.to_be_bytes());
    v.extend_from_slice(&cipher.integ.to_be_bytes());
    v.extend_from_slice(child.spi_out());
    v.extend_from_slice(child.spi_in());
    v.push(half);
    v.extend_from_slice(keys_out);
    v.extend_from_slice(keys_in);
    Ok(())
}

/// Draws SPI, nonce and DH value of our rekey (RFC 7296, sections 1.3.3 and
/// 2.17). `old_spi_in` is our inbound SPI of the SA being replaced (4
/// octets); `pfs_group` is 14, 15 or 19, or below zero for no new exchange.
/// Returns a handle, or zero with the code in `status[0]`.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRekeyNew(
    env: JNIEnv,
    _class: JClass,
    old_spi_in: JByteArray,
    pfs_group: jint,
    status: JIntArray,
) -> jlong {
    let make = || -> Result<ChildRekey, jint> {
        let spi: [u8; 4] = read_all(&env, &old_spi_in)
            .and_then(|v| v.try_into().ok())
            .ok_or(BAD_ARG)?;
        let group = match pfs_group {
            g if g < 0 => None,
            g => Some(u16::try_from(g).map_err(|_| BAD_ARG)?),
        };
        ChildRekey::new(spi, group, &mut Os).map_err(|e| crate::conv::code(&e))
    };
    handle_out(&env, &status, make())
}

/// Writes the request of our rekey (RFC 7296, section 1.3.3).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRekeyRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    sa_handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contracts of `rekey` and `sa`.
    let (Some(rekey), Some(sa)) = (unsafe { rekey(handle) }, unsafe { sa(sa_handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| rekey.request(sa, &mut Os, buf))
}

/// Reads the response of our rekey and writes the new Child SA. A refusal
/// is `-(PEER + type)` or `-(INVALID_KE + group)` (RFC 7296, section 3.10.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRekeyResponse(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    sa_handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contracts of `rekey` and `sa`.
    let (Some(rekey), Some(sa)) = (unsafe { rekey(handle) }, unsafe { sa(sa_handle) }) else {
        return BAD_HANDLE;
    };
    let Some(mut message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| {
        let mut child = rekey.response(sa, &mut message)?;
        let mut v = Vec::new();
        let packed = pack(&mut v, &child);
        child.wipe();
        packed?;
        let n = put(buf, &v);
        v.fill(0);
        n
    })
}

/// Frees a `ChildRekey` and its private value; zero is ignored.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRekeyClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeChildRekeyNew`, closed once.
        drop(unsafe { Box::from_raw(handle as *mut ChildRekey) });
    }
}

/// Answers a CREATE_CHILD_SA request that rekeys a Child SA (RFC 7296,
/// sections 1.3.3 and 2.8); the result is in the module comment. A repeated
/// request is `BadHeader`: Java sends its cached response again.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRespond(
    env: JNIEnv,
    _class: JClass,
    sa_handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(sa_handle) }) else {
        return BAD_HANDLE;
    };
    let Some(mut message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| {
        let opened = protect::open(sa, &mut message)?;
        let mut response = vec![0u8; MESSAGE_MAX];
        let answer = child::respond(sa, &opened, &mut Os, &mut response)?;
        let size = u16::try_from(answer.len).map_err(|_| Error::TooMany)?;
        let mut v = vec![u8::from(answer.created.is_some())];
        v.extend_from_slice(&size.to_be_bytes());
        v.extend_from_slice(response.get(..answer.len).ok_or(Error::BufferTooSmall)?);
        if let Some(mut rekeyed) = answer.created {
            v.extend_from_slice(&rekeyed.replaced);
            let packed = pack(&mut v, &rekeyed.child);
            rekeyed.child.wipe();
            packed?;
        }
        let n = put(buf, &v);
        v.fill(0);
        n
    })
}

/// Message ID of our rekey request, set by `nativeChildRekeyRequest`: the
/// response carries it (RFC 7296, section 2.2). Below zero for a bad handle.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeChildRekeyMessageId(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    // SAFETY: see the contract of `rekey`.
    unsafe { rekey(handle) }.map_or(-1, |r| jlong::from(r.message_id()))
}
