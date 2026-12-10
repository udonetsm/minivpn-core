//! NAT traversal bytes (RFC 7296, section 2.23; RFC 3948, section 2.2): the
//! JNI face of `nat`. Java owns the sockets and the keepalive timer.

use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint};
use jni::JNIEnv;
use nat::Datagram;

use crate::conv::{code, read, read_all, read_hash, with_buf, BAD_ARG};

/// The datagram is too short to be IKE or ESP (RFC 3948, section 2.2).
const MALFORMED: jint = -24;

/// Writes the NAT detection hash of both SPIs, an address (4 or 16 octets)
/// and a port into `out` (20 octets): the data of NAT_DETECTION_SOURCE_IP
/// and NAT_DETECTION_DESTINATION_IP (RFC 7296, section 2.23).
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeNatHash(
    env: JNIEnv,
    _class: JClass,
    spi_i: JByteArray,
    spi_r: JByteArray,
    address: JByteArray,
    port: jint,
    out: JByteArray,
) -> jint {
    let (Some(spi_i), Some(spi_r), Some(address), Ok(port)) = (
        read_spi(&env, &spi_i),
        read_spi(&env, &spi_r),
        read_all(&env, &address),
        u16::try_from(port),
    ) else {
        return BAD_ARG;
    };
    if address.len() != 4 && address.len() != 16 {
        return BAD_ARG;
    }
    let hash = nat::detection_hash(&spi_i, &spi_r, &address, port);
    with_buf(&env, &out, |buf| {
        buf.get_mut(..hash.len())
            .ok_or(code(&ike::Error::BufferTooSmall))?
            .copy_from_slice(&hash);
        Ok(hash.len())
    })
}

/// True if the received hash equals the computed one: no NAT on that side
/// (RFC 7296, section 2.23). `computed` is 20 octets.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeNatSame(
    env: JNIEnv,
    _class: JClass,
    computed: JByteArray,
    received: JByteArray,
) -> jboolean {
    let (Some(computed), Some(received)) = (read_hash(&env, &computed), read_all(&env, &received))
    else {
        return 0;
    };
    jboolean::from(nat::same(&computed, &received))
}

/// Sorts a datagram of port 4500 (RFC 3948, section 2.2): 0 keepalive,
/// 1 IKE, which starts after the 4 octets of the Non-ESP Marker, 2 ESP,
/// which starts at 0; `-24` if it is too short.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeNatClassify(
    env: JNIEnv,
    _class: JClass,
    datagram: JByteArray,
    len: jint,
) -> jint {
    let Some(datagram) = read(&env, &datagram, len) else {
        return BAD_ARG;
    };
    match nat::classify(&datagram) {
        Ok(Datagram::Keepalive) => 0,
        Ok(Datagram::Ike(_)) => 1,
        Ok(Datagram::Esp(_)) => 2,
        Err(_) => MALFORMED,
    }
}

/// Writes an IKE message behind the Non-ESP Marker (RFC 7296,
/// section 3.1) and returns the size. Messages sent from port 500 have none.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Ike_nativeNatWrapIke(
    env: JNIEnv,
    _class: JClass,
    message: JByteArray,
    len: jint,
    out: JByteArray,
) -> jint {
    let Some(message) = read(&env, &message, len) else {
        return BAD_ARG;
    };
    with_buf(&env, &out, |buf| {
        nat::wrap_ike(&message, buf).map_err(|e| match e {
            nat::Error::Malformed => MALFORMED,
            nat::Error::BufferTooSmall => code(&ike::Error::BufferTooSmall),
        })
    })
}

/// A SPI of 8 octets.
fn read_spi(env: &JNIEnv, array: &JByteArray) -> Option<[u8; 8]> {
    read_all(env, array)?.try_into().ok()
}
