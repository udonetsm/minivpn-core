//! MOBIKE address update (RFC 4555, section 3.5): the JNI face of
//! `mobike::Update` over `ike::info::request`. The hashes come from
//! `nativeNatHash` for the new local address and the peer address.

use ike::info::{self, Items};
use jni::objects::{JByteArray, JClass, JIntArray};
use jni::sys::{jint, jlong};
use jni::JNIEnv;
use mobike::Update;

use crate::conv::{read_hash, with_out, BAD_ARG, BAD_HANDLE};
use crate::rng::Os;
use crate::sa::sa;

/// Writes an INFORMATIONAL request with UPDATE_SA_ADDRESSES and both NAT
/// detection hashes (RFC 4555, section 3.5) and the Message ID it uses into
/// `id[0]`. Java sends it from the new address; the response carries the
/// same ID (RFC 7296, section 2.2). `source` and `destination` are 20 octets.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeMobikeUpdate(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    source: JByteArray,
    destination: JByteArray,
    id: JIntArray,
    out: JByteArray,
) -> jint {
    // SAFETY: see the contract of `sa`.
    let Some(sa) = (unsafe { sa(handle) }) else {
        return BAD_HANDLE;
    };
    let (Some(source), Some(destination)) =
        (read_hash(&env, &source), read_hash(&env, &destination))
    else {
        return BAD_ARG;
    };
    let update = Update {
        source: &source,
        destination: &destination,
    };
    let notifies = update.notifications();
    let items = Items {
        notifies: &notifies,
        ..Items::default()
    };
    let mut message_id = 0u32;
    let result = with_out(&env, &out, |buf| {
        let (made, n) = info::request(sa, &items, &mut Os, buf)?;
        message_id = made;
        Ok(n)
    });
    if result >= 0 {
        let _ = env.set_int_array_region(&id, 0, &[message_id as jint]);
    }
    result
}
