//! JNI binding of `esp` for the Java class `ru.minisip.vpn.Esp`.
//!
//! A handle is a pointer owned by one Java object; there is no global state.
//! Java must not call `nativeClose` while another call uses the handle, and
//! must not use the handle afterwards.

mod sa;

use jni::{
    objects::{JByteArray, JClass},
    sys::{jbyteArray, jint, jlong, jstring},
    JNIEnv,
};

use sa::Sa;

/// Borrows the SA behind a handle; zero means closed.
///
/// # Safety
/// `handle` is zero or comes from `nativeNew` and is not yet closed.
unsafe fn sa<'a>(handle: jlong) -> Option<&'a Sa> {
    (handle as *const Sa).as_ref()
}

/// Copies the first `len` octets of a Java array.
fn read(env: &JNIEnv, array: &JByteArray, len: jint) -> Option<Vec<u8>> {
    let len = usize::try_from(len).ok()?;
    let mut data = env.convert_byte_array(array).ok()?;
    if len > data.len() {
        return None;
    }
    data.truncate(len);
    Some(data)
}

/// Returns a new Java array, or `null`.
fn write(env: &JNIEnv, data: Option<Vec<u8>>) -> jbyteArray {
    data.and_then(|d| env.byte_array_from_slice(&d).ok())
        .map_or(std::ptr::null_mut(), |a| a.as_raw())
}

/// Returns a handle, or zero for unsupported parameters.
#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Esp_nativeNew(
    env: JNIEnv,
    _class: JClass,
    encr: jint,
    key_bits: jint,
    integ: jint,
    keymat_out: JByteArray,
    keymat_in: JByteArray,
    spi_out: jlong,
    spi_in: jlong,
) -> jlong {
    let create = || {
        let suite = (
            u16::try_from(encr).ok()?,
            u16::try_from(key_bits).ok()?,
            u16::try_from(integ).ok()?,
        );
        let out = env.convert_byte_array(&keymat_out).ok()?;
        let input = env.convert_byte_array(&keymat_in).ok()?;
        let spis = (u32::try_from(spi_out).ok()?, u32::try_from(spi_in).ok()?);
        Sa::new(suite, (&out, &input), spis).ok()
    };
    create().map_or(0, |sa| Box::into_raw(Box::new(sa)) as jlong)
}

#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Esp_nativeWrap(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    ip: JByteArray,
    len: jint,
) -> jbyteArray {
    // SAFETY: see the contract of the crate.
    let packet = unsafe { sa(handle) }.and_then(|sa| sa.wrap(&read(&env, &ip, len)?));
    write(&env, packet)
}

#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Esp_nativeUnwrap(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    packet: JByteArray,
    len: jint,
) -> jbyteArray {
    // SAFETY: see the contract of the crate.
    let ip = unsafe { sa(handle) }.and_then(|sa| sa.unwrap(&mut read(&env, &packet, len)?));
    write(&env, ip)
}

#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Esp_nativeDrops(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    // SAFETY: see the contract of the crate.
    unsafe { sa(handle) }
        .and_then(|sa| env.new_string(sa.drops()).ok())
        .map_or(std::ptr::null_mut(), |s| s.as_raw())
}

#[no_mangle]
pub extern "system" fn Java_ru_minisip_vpn_Esp_nativeClose(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        // SAFETY: the handle comes from `nativeNew` and is closed only once.
        drop(unsafe { Box::from_raw(handle as *mut Sa) });
    }
}
