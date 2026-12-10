//! INFORMATIONAL exchanges (RFC 7296, sections 1.4 and 2.4): DPD, Delete and
//! notifications such as the MOBIKE address update (RFC 4555, section 3.5).
//! The JNI face of `ike::info`.
//!
//! The items of a message, as Java packs them: flags (1: bit 0 deletes the
//! IKE SA), number of SPIs (1), the inbound SPIs of the Child SAs to delete
//! (4 each, section 1.4.1), then notifications to the end of the array:
//! `type (2) | length (2) | data`, big endian. An array of two zero octets is
//! the empty message of DPD.

use ike::info::{self, Items};
use ike::window::Request;
use ike::Error;
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

use crate::conv::{code, read_all, with_out, BAD_ARG, BAD_HANDLE};
use crate::rng::Os;
use crate::sa::sa;

/// The items of a message, borrowed from the packed array.
struct Parsed<'a> {
    delete_ike: bool,
    spis: Vec<[u8; 4]>,
    notifies: Vec<(u16, &'a [u8])>,
}

impl<'a> Parsed<'a> {
    /// Reads the packed items; `None` if the array is cut short.
    fn doit(bytes: &'a [u8]) -> Option<Self> {
        let (&flags, rest) = bytes.split_first()?;
        let (&count, mut rest) = rest.split_first()?;
        let mut spis = Vec::new();
        for _ in 0..count {
            let (spi, tail) = rest.split_first_chunk::<4>()?;
            spis.push(*spi);
            rest = tail;
        }
        let mut notifies = Vec::new();
        while !rest.is_empty() {
            let (head, tail) = rest.split_first_chunk::<4>()?;
            let kind = u16::from_be_bytes([head[0], head[1]]);
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            notifies.push((kind, tail.get(..len)?));
            rest = tail.get(len..)?;
        }
        Some(Parsed {
            delete_ike: flags & 1 != 0,
            spis,
            notifies,
        })
    }

    fn items(&self) -> Items<'_> {
        Items {
            notifies: &self.notifies,
            delete_ike: self.delete_ike,
            delete_child: &self.spis,
        }
    }
}

/// Writes an INFORMATIONAL request (RFC 7296, section 1.4) and the Message
/// ID it uses into `id[0]`; the response carries the same ID (section 2.2).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInfoRequest(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    items: JByteArray,
    id: JIntArray,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(bytes) = read_all(&env, &items) else {
        return BAD_ARG;
    };
    let Some(parsed) = Parsed::doit(&bytes) else {
        return BAD_ARG;
    };
    let mut message_id = 0u32;
    let result = with_out(&env, &out, |buf| {
        let (made, n) = info::request(sa, &parsed.items(), &mut Os, buf)?;
        message_id = made;
        Ok(n)
    });
    if result >= 0 {
        let _ = env.set_int_array_region(&id, 0, &[message_id as jint]);
    }
    result
}

/// Writes the response to the INFORMATIONAL request `message_id` (RFC 7296,
/// section 1.4) and takes the ID as seen (section 2.1). A repeated request is
/// `BadHeader`: Java sends its cached response again.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeInfoResponse(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    message_id: jint,
    items: JByteArray,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let Some(bytes) = read_all(&env, &items) else {
        return BAD_ARG;
    };
    let Some(parsed) = Parsed::doit(&bytes) else {
        return BAD_ARG;
    };
    let id = message_id as u32;
    if sa.window.request(id) == Request::Retransmission {
        return code(&Error::BadHeader);
    }
    with_out(&env, &out, |buf| {
        info::response(sa, id, &parsed.items(), &mut Os, buf)
    })
}
