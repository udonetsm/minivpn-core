//! IKE_AUTH of the initiator (RFC 7296, sections 1.2, 2.15 and 2.16): the
//! JNI face of `ike::auth`.
//!
//! The certificate check stays in Java (`Certs`). Java gets the octets it
//! needs: the certificates and the AUTH payload from `nativeAuthReply`, and
//! `nativeAuthNonceI` and `nativeAuthMacedIdr` for the signed octets
//! `RealMessage2 | Ni | prf(SK_pr, IDr')` (RFC 7296, section 2.15).
//!
//! Summary of `nativeAuthReply`: items one after another, each
//! `tag (1) | length (2, big endian) | value`:
//! - 1: the EAP message as sent (RFC 7296, section 3.16);
//! - 2: Auth Method (1) and Authentication Data (RFC 7296, section 3.8);
//! - 3: one DER certificate; the first is the server's (section 3.6).
//!
//! Result of `nativeAuthFinish`, in this order (RFC 7296, sections 2.9,
//! 2.17 and 2.19), numbers big endian:
//! - MOBIKE agreed (1), address (4), number of DNS servers (1), four DNS
//!   slots of 4 octets (`ike::config::MAX_DNS`);
//! - ESP Encryption id (2), key bits (2), Integrity id (2), outbound SPI (4),
//!   inbound SPI (4);
//! - octets of one direction `n` (1), outbound keys (`n`), inbound keys (`n`);
//! - number of routes (1), then address (4) and prefix (1) of each.

use ike::auth::{Established, Handshake, Login, Reply};
use ike::identity::Identity;
use ike::ts::Cidr;
use ike::Error;
use ike_crypto::PRF_MAX_LEN;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint, jlong};
use jni::JNIEnv;

use crate::child;
use crate::conv::{push, put, read, read_all, read_opt, with_out, BAD_ARG, BAD_HANDLE};
use crate::rng::Os;

const TAG_EAP: u8 = 1;
const TAG_AUTH: u8 = 2;
const TAG_CERT: u8 = 3;
/// Most subnets of the tunnel one `nativeAuthFinish` reports; more is
/// `TooMany` (RFC 7296, section 2.9).
const MAX_ROUTES: usize = 32;

/// Borrows the `Handshake` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeInitResponse` and is not closed or
/// consumed by `nativeAuthIntoSa`; Java makes no concurrent call with it.
unsafe fn hs<'a>(handle: jlong) -> Option<&'a mut Handshake> {
    (handle as *mut Handshake).as_mut()
}

/// Writes the first IKE_AUTH request: IDi, AUTH (with a `psk` only), CP, SA,
/// TSi, TSr (RFC 7296, section 1.2). `identity` is the text of IDi
/// (section 3.5); `psk` is `null` for EAP (section 2.16);
/// `realMessage1` is our IKE_SA_INIT request.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthFirstRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    identity: JByteArray,
    psk: JByteArray,
    mobike: jboolean,
    real_message1: JByteArray,
    len1: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    let (Some(identity), Ok(psk), Some(message1)) = (
        read_all(&env, &identity),
        read_opt(&env, &psk),
        read(&env, &real_message1, len1),
    ) else {
        return BAD_ARG;
    };
    let login = Login {
        identity: Identity::doit(&identity),
        psk: psk.as_deref(),
        mobike: mobike != 0,
    };
    with_out(&env, &out, |buf| {
        hs.first_request(&login, &message1, &mut Os, buf)
    })
}

/// Writes a request with one EAP message, the answer to the server
/// (RFC 7296, section 2.16).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthEapRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| hs.eap_request(&message, &mut Os, buf))
}

/// Writes the last request of an EAP login: AUTH from the `msk` of the EAP
/// method (RFC 7296, section 2.16).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthFinalRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    msk: JByteArray,
    real_message1: JByteArray,
    len1: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    let (Some(mut msk), Some(message1)) = (read_all(&env, &msk), read(&env, &real_message1, len1))
    else {
        return BAD_ARG;
    };
    let result = with_out(&env, &out, |buf| {
        hs.final_request(&msk, &message1, &mut Os, buf)
    });
    msk.fill(0);
    result
}

/// Opens a response that is not the last one and writes its summary
/// (layout in the module comment). An error notification is
/// `-(PEER + type)`: AUTHENTICATION_FAILED (24) after an EAP request means
/// a wrong login or password (RFC 7296, section 3.10.1).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthReply(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(mut message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_out(&env, &out, |buf| {
        let reply = hs.reply(&mut message)?;
        put(buf, &summary(&reply)?)
    })
}

/// Writes our nonce of IKE_SA_INIT: Ni of the signed octets
/// (RFC 7296, section 2.15).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthNonceI(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| put(buf, hs.nonce_i()))
}

/// Writes `prf(SK_pr, IDr')`, the third part of the signed octets; needs a
/// reply with IDr before (RFC 7296, section 2.15).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthMacedIdr(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    with_out(&env, &out, |buf| {
        let mut mac = [0u8; PRF_MAX_LEN];
        let n = hs.maced_idr(&mut mac)?;
        put(buf, mac.get(..n).ok_or(Error::BufferTooSmall)?)
    })
}

/// Opens the last response, checks its AUTH with `secret` (the shared key,
/// or the MSK of EAP) and ends the login (RFC 7296, section 2.15). Writes
/// the result (layout in the module comment). `realMessage2` is the
/// IKE_SA_INIT response.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthFinish(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message: JByteArray,
    len: jint,
    secret: JByteArray,
    real_message2: JByteArray,
    len2: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `hs`.
    let Some(hs) = (unsafe { hs(handle) }) else {
        return BAD_HANDLE;
    };
    let (Some(mut message), Some(mut secret), Some(message2)) = (
        read(&env, &message, len),
        read_all(&env, &secret),
        read(&env, &real_message2, len2),
    ) else {
        return BAD_ARG;
    };
    let result = with_out(&env, &out, |buf| {
        let reply = hs.reply(&mut message)?;
        let mut routes = [Cidr {
            address: [0; 4],
            prefix: 0,
        }; MAX_ROUTES];
        let mut est = hs.finish(&reply, &secret, &message2, &mut routes)?;
        let packed = pack(&est, routes.get(..est.routes).ok_or(Error::TooMany)?);
        est.child.wipe();
        let mut packed = packed?;
        let n = put(buf, &packed);
        packed.fill(0);
        n
    });
    secret.fill(0);
    result
}

/// Gives the IKE SA when the login is over and consumes the `Handshake`
/// handle (RFC 7296, section 2.14). Free the result with `nativeSaClose`.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthIntoSa(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    if handle == 0 {
        return 0;
    }
    // SAFETY: the handle comes from `nativeInitResponse` and is consumed once.
    let handshake = unsafe { Box::from_raw(handle as *mut Handshake) };
    Box::into_raw(Box::new(handshake.into_sa())) as jlong
}

/// Frees a `Handshake` that did not reach `nativeAuthIntoSa`; zero is
/// ignored.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeAuthClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeInitResponse` and is closed once.
        drop(unsafe { Box::from_raw(handle as *mut Handshake) });
    }
}

/// The EAP message, the AUTH payload and the certificates of a response
/// (RFC 7296, sections 3.6, 3.8 and 3.16).
fn summary(reply: &Reply<'_>) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    if let Some(eap) = reply.eap()? {
        // Code, Identifier, Length and Type precede the data.
        let mut message = vec![0u8; 5 + eap.data.len()];
        let n = eap.write(&mut message)?;
        message.truncate(n);
        push(&mut v, TAG_EAP, &[&message])?;
    }
    if let Some(auth) = reply.auth()? {
        push(&mut v, TAG_AUTH, &[&[auth.method], auth.data])?;
    }
    for der in reply.certs() {
        push(&mut v, TAG_CERT, &[der])?;
    }
    Ok(v)
}

/// The result of a login in the layout of the module comment. The caller
/// wipes the returned keys.
fn pack(est: &Established, routes: &[Cidr]) -> Result<Vec<u8>, Error> {
    let dns_len = u8::try_from(est.lease.dns_len).map_err(|_| Error::TooMany)?;
    let count = u8::try_from(routes.len()).map_err(|_| Error::TooMany)?;
    let mut v = Vec::with_capacity(192 + 5 * routes.len());
    v.push(u8::from(est.mobike));
    v.extend_from_slice(&est.lease.address);
    v.push(dns_len);
    for dns in &est.lease.dns {
        v.extend_from_slice(dns);
    }
    child::pack(&mut v, &est.child)?;
    v.push(count);
    for route in routes {
        v.extend_from_slice(&route.address);
        v.push(route.prefix);
    }
    Ok(v)
}
