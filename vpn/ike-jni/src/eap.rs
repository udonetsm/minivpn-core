//! EAP messages and EAP-MSCHAPv2 for IKE_AUTH (RFC 7296, sections 2.16 and
//! 3.16; RFC 3748, section 4.1; RFC 2759): the JNI face of `eap-mschapv2`
//! and `ike_wire::eap`.
//!
//! The EAP message in the summary of `nativeAuthReply` has Code at octet 0,
//! Identifier at 1, Type at 4 and Type-Data from 5 (RFC 3748, section 4.1).
//! The order of an MS-CHAPv2 login:
//! 1. Request Identity (Type 1): `nativeEapWrite(2, id, 1, username)`.
//! 2. Request Type 26 with a Challenge: `nativeMschapStart`, then
//!    `nativeMschapResponse`, then `nativeEapWrite(2, id, 26, ...)`.
//! 3. Request Type 26 with a Success: `nativeMschapVerify` writes the
//!    Type-Data of the acknowledgement; send it as in step 2.
//! 4. EAP Success (Code 3): `nativeMschapMsk` is the secret of
//!    `nativeAuthFinalRequest` and `nativeAuthFinish`.
//!
//! The password and the keys stay behind the handle until Java asks for the
//! MSK; they are wiped when the handle is closed.

use eap_mschapv2::{Credentials, Error as MsError, Packet, Session, SUCCESS_ACK};
use ike::{Error, Random};
use ike_wire::eap::Eap;
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{
    code, handle_out, put, read, read_all, read_opt, with_buf, with_out, BAD_ARG, BAD_HANDLE,
};
use crate::rng::Os;

/// A message is shorter than its fields say (RFC 2759, sections 4 to 7).
const MALFORMED: jint = -20;
/// The Authenticator Response of the server is wrong: it does not know the
/// password (RFC 2759, section 8.7).
const AUTHENTICATOR: jint = -21;
/// The packet is not the one this step needs.
const WRONG_PACKET: jint = -22;
/// The server sent a Failure: a wrong login or password (RFC 2759,
/// section 7).
const SERVER_FAILURE: jint = -23;

/// Octets that are zeroed when dropped.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// One MS-CHAPv2 login: the session of the Challenge and what the Response
/// and the check of the Success need again (RFC 2759, sections 5 and 8.7).
struct Login {
    session: Session,
    /// MS-CHAPv2-ID of the Challenge (RFC 2759, section 4).
    id: u8,
    username: Vec<u8>,
    /// UTF-8, checked when the login was made.
    password: Wiped,
}

impl Login {
    fn credentials(&self) -> Result<Credentials<'_>, jint> {
        let password = core::str::from_utf8(&self.password.0).map_err(|_| BAD_ARG)?;
        Ok(Credentials {
            username: &self.username,
            password,
        })
    }
}

impl Drop for Login {
    fn drop(&mut self) {
        self.session.msk.fill(0);
    }
}

/// Code of an error of `eap-mschapv2`.
fn ms_code(e: MsError) -> jint {
    match e {
        MsError::Malformed => MALFORMED,
        MsError::BufferTooSmall => code(&Error::BufferTooSmall),
        MsError::Authenticator => AUTHENTICATOR,
    }
}

/// Borrows the `Login` behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeMschapStart` and is not yet closed.
unsafe fn login<'a>(handle: jlong) -> Option<&'a Login> {
    (handle as *const Login).as_ref()
}

/// Writes an EAP message (RFC 7296, section 3.16). `kind` below zero means
/// no Type, as in Success and Failure; `data` may be `null`.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeEapWrite(
    env: JNIEnv,
    _class: JClass,
    eap_code: jint,
    identifier: jint,
    kind: jint,
    data: JByteArray,
    out: JByteArray,
) -> jint {
    let (Ok(eap_code), Ok(identifier)) = (u8::try_from(eap_code), u8::try_from(identifier)) else {
        return BAD_ARG;
    };
    let kind = match kind {
        k if k < 0 => None,
        k => match u8::try_from(k) {
            Ok(k) => Some(k),
            Err(_) => return BAD_ARG,
        },
    };
    let Ok(data) = read_opt(&env, &data) else {
        return BAD_ARG;
    };
    let data = data.unwrap_or_default();
    let eap = Eap {
        code: eap_code,
        identifier,
        kind,
        data: &data,
    };
    with_out(&env, &out, |buf| Ok(eap.write(buf)?))
}

/// Answers the Challenge in `type_data` (RFC 2759, section 8.1) and returns
/// a handle, or zero with the code in `status[0]`. The password is UTF-8.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMschapStart(
    env: JNIEnv,
    _class: JClass,
    type_data: JByteArray,
    len: jint,
    username: JByteArray,
    password: JByteArray,
    status: JIntArray,
) -> jlong {
    let start = || -> Result<Login, jint> {
        let type_data = read(&env, &type_data, len).ok_or(BAD_ARG)?;
        let username = read_all(&env, &username).ok_or(BAD_ARG)?;
        let password = Wiped(read_all(&env, &password).ok_or(BAD_ARG)?);
        let Packet::Challenge { id, challenge, .. } = Packet::doit(&type_data).map_err(ms_code)?
        else {
            return Err(WRONG_PACKET);
        };
        let text = core::str::from_utf8(&password.0).map_err(|_| BAD_ARG)?;
        // The Peer-Challenge is 16 fresh random octets (RFC 2759, section 5).
        let mut peer = [0u8; 16];
        Os.fill(&mut peer);
        let credentials = Credentials {
            username: &username,
            password: text,
        };
        let session = Session::doit(&credentials, challenge, peer);
        peer.fill(0);
        Ok(Login {
            session,
            id,
            username,
            password,
        })
    };
    handle_out(&env, &status, start())
}

/// Writes the Type-Data of the Response (RFC 2759, section 5).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMschapResponse(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `login`.
    let Some(login) = (unsafe { login(handle) }) else {
        return BAD_HANDLE;
    };
    with_buf(&env, &out, |buf| {
        login
            .session
            .write_response(login.id, &login.username, buf)
            .map_err(ms_code)
    })
}

/// Checks the Authenticator Response of a Success (RFC 2759, section 8.7)
/// and writes the Type-Data of the acknowledgement. A Failure is
/// `SERVER_FAILURE` (-23).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMschapVerify(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    type_data: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `login`.
    let Some(login) = (unsafe { login(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(type_data) = read(&env, &type_data, len) else {
        return BAD_ARG;
    };
    with_buf(&env, &out, |buf| {
        match Packet::doit(&type_data).map_err(ms_code)? {
            Packet::Success { message, .. } => {
                let credentials = login.credentials()?;
                login
                    .session
                    .verify_success(&credentials, message)
                    .map_err(ms_code)?;
                put(buf, &SUCCESS_ACK).map_err(|e| code(&e))
            }
            Packet::Failure { .. } => Err(SERVER_FAILURE),
            Packet::Challenge { .. } => Err(WRONG_PACKET),
        }
    })
}

/// Writes the 64 octets of the MSK: the secret of AUTH (RFC 7296,
/// section 2.16). Java wipes its copy.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMschapMsk(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `login`.
    let Some(login) = (unsafe { login(handle) }) else {
        return BAD_HANDLE;
    };
    with_buf(&env, &out, |buf| {
        put(buf, &login.session.msk).map_err(|e| code(&e))
    })
}

/// Frees a `Login` and wipes its keys; zero is ignored.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMschapClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeMschapStart` and is closed once.
        drop(unsafe { Box::from_raw(handle as *mut Login) });
    }
}
