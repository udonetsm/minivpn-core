//! The IKE SA handle: made by `nativeAuthIntoSa`, `nativeIkeRekeyResponse`
//! or `nativeIkeRespond`, freed by Java (RFC 7296, sections 2.14 and 2.18).

use ike::protect::{self, Opened};
use ike::window::Request;
use ike::{Error, IkeSa};
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{push, put, read, with_out, BAD_ARG, BAD_HANDLE, JNI_FAIL};

/// Borrows the `IkeSa` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from a function named above and is not yet
/// closed; Java makes no concurrent call with it.
pub(crate) unsafe fn sa<'a>(handle: jlong) -> Option<&'a mut IkeSa> {
    (handle as *mut IkeSa).as_mut()
}

/// Checks, decrypts and summarizes a message of this IKE SA (RFC 7296,
/// sections 3.1 and 3.14). The summary is the Exchange Type (1), flags (1:
/// bit 0 response, bit 1 retransmission of a request), the Message ID (4,
/// big endian) and one item `kind (1) | length (2) | body` per payload; no
/// items is a DPD request (section 1.4). Nothing changes in the SA: the
/// message can be opened again by the functions that answer it.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeSaOpen(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(mut message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| {
        let opened = protect::open(sa, &mut message)?;
        put(buf, &summary(sa, &opened)?)
    })
}

/// Marks the response with this Message ID as answered (RFC 7296,
/// section 2.2): 1 if we waited for it, 0 if not, so the response is a
/// stray or a repeat and is dropped. `nativeChildRekeyResponse` and
/// `nativeIkeRekeyResponse` do this themselves.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeSaAcked(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message_id: jint,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let id = message_id as u32;
    if sa.window.awaits(id) {
        sa.window.acked(id);
        1
    } else {
        0
    }
}

/// Frees an `IkeSa`; zero is ignored. The Child SAs keep their own keys
/// (RFC 7296, section 2.17).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeSaClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from a function named at `sa`, closed once.
        drop(unsafe { Box::from_raw(handle as *mut IkeSa) });
    }
}

/// The summary of an opened message (layout at `nativeSaOpen`).
fn summary(sa: &IkeSa, opened: &Opened<'_>) -> Result<Vec<u8>, Error> {
    let response = opened.is_response();
    // `Window` is `Copy`: this is a look at the Message ID, not a commit
    // (RFC 7296, section 2.1).
    let mut look = sa.window;
    let repeat = !response && look.request(opened.header.message_id) == Request::Retransmission;
    let mut v = vec![
        opened.header.exchange_type,
        u8::from(response) | (u8::from(repeat) << 1),
    ];
    v.extend_from_slice(&opened.header.message_id.to_be_bytes());
    for payload in opened.payloads().flatten() {
        push(&mut v, payload.kind, &[payload.data])?;
    }
    Ok(v)
}

/// Writes both SPIs of the IKE SA, initiator first (16 octets): inputs of
/// the NAT detection hashes (RFC 7296, sections 2.23 and 3.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeSaSpis(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| {
        let mut both = [0u8; 16];
        both[..8].copy_from_slice(sa.spi_i());
        both[8..].copy_from_slice(sa.spi_r());
        put(buf, &both)
    })
}

/// Writes the Message IDs of our side into `ids`: the next request we send
/// and the lowest one no response has covered (RFC 7296, sections 1.4.1 and
/// 2.2). As `int[2]`, bit patterns of unsigned numbers.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeSaWindow(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    ids: JIntArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let both = [sa.window.peek_next() as jint, sa.window.ack_floor() as jint];
    match env.set_int_array_region(&ids, 0, &both) {
        Ok(()) => 0,
        Err(_) => JNI_FAIL,
    }
}
