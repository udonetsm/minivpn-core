//! Rekey of the IKE SA with CREATE_CHILD_SA (RFC 7296, sections 1.3.2, 2.8
//! and 2.18), as the initiator and as the responder: the JNI face of
//! `ike::rekey`. The new SA is a new `IkeSa` handle; the Child SAs go on
//! unchanged (section 2.18). After the swap Java closes the old SA with an
//! INFORMATIONAL Delete over it (section 1.3.2).

use ike::protect;
use ike::rekey::{self, IkeRekey};
use ike::{Error, IkeSa};
use jni::objects::{JByteArray, JClass, JIntArray, JLongArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{code, handle_out, put, read, with_out, BAD_ARG, BAD_HANDLE, MESSAGE_MAX};
use crate::rng::Os;
use crate::sa::sa;

/// Borrows the `IkeRekey` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeIkeRekeyNew` and is not yet
/// closed; Java makes no concurrent call with it.
unsafe fn borrow<'a>(handle: jlong) -> Option<&'a mut IkeRekey> {
    (handle as *mut IkeRekey).as_mut()
}

/// Draws the new SPI, nonce and DH value (RFC 7296, sections 2.6, 2.10 and
/// 2.12).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRekeyNew(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    Box::into_raw(Box::new(IkeRekey::new(&mut Os))) as jlong
}

/// Writes the request of our rekey (RFC 7296, section 1.3.2).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRekeyRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    sa_handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contracts of `borrow` and `sa`.
    let (Some(rekey), Some(sa)) = (unsafe { borrow(handle) }, unsafe { sa(sa_handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| rekey.request(sa, &mut Os, buf))
}

/// Reads the response of our rekey and returns the new IKE SA, or zero with
/// the code in `status[0]`: NO_ADDITIONAL_SAS is `-(PEER + type)`, a refusal
/// or a collision (RFC 7296, section 2.8.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRekeyResponse(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    sa_handle: jlong,
    message: JByteArray,
    len: jint,
    status: JIntArray,
) -> jlong {
    let made = || -> Result<IkeSa, jint> {
        // SAFETY: see the contracts of `borrow` and `sa`.
        let rekey = unsafe { borrow(handle) }.ok_or(BAD_HANDLE)?;
        let sa = unsafe { sa(sa_handle) }.ok_or(BAD_HANDLE)?;
        let mut message = read(&env, &message, len).ok_or(BAD_ARG)?;
        rekey.response(sa, &mut message).map_err(|e| code(&e))
    };
    handle_out(&env, &status, made())
}

/// Frees an `IkeRekey` and its private value; zero is ignored.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRekeyClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeIkeRekeyNew`, closed once.
        drop(unsafe { Box::from_raw(handle as *mut IkeRekey) });
    }
}

/// Answers a CREATE_CHILD_SA request that rekeys the IKE SA (RFC 7296,
/// sections 1.3.2 and 2.18). The response is protected with the old keys:
/// it is written into `out` and its size returned. `created[0]` is the new
/// IKE SA, or zero for a refusal. A repeated request is `BadHeader`: Java
/// sends its cached response again.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRespond(
    env: JNIEnv,
    _class: JClass,
    sa_handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
    created: JLongArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(sa_handle) }) else {
        return BAD_HANDLE;
    };
    let Some(mut message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    let mut new_handle: jlong = 0;
    let result = with_out(&env, &out, |buf| {
        let opened = protect::open(sa, &mut message)?;
        let mut response = vec![0u8; MESSAGE_MAX];
        let answer = rekey::respond(sa, &opened, &mut Os, &mut response)?;
        let n = put(
            buf,
            response.get(..answer.len).ok_or(Error::BufferTooSmall)?,
        )?;
        if let Some(new) = answer.created {
            new_handle = Box::into_raw(Box::new(new)) as jlong;
        }
        Ok(n)
    });
    // `created` is a `long[1]`.
    let _ = env.set_long_array_region(&created, 0, &[new_handle]);
    result
}

/// Message ID of our rekey request, set by `nativeIkeRekeyRequest`: the
/// response carries it (RFC 7296, section 2.2). Below zero for a bad handle.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeIkeRekeyMessageId(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    // SAFETY: see the contract of `borrow`.
    unsafe { borrow(handle) }.map_or(-1, |r| jlong::from(r.message_id()))
}
