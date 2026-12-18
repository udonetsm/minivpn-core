# minivpn-core: Спецификация FFI/JNI слоя и публичного API

Документ содержит подробное описание архитектуры, публичных интерфейсов и методов взаимодействия между нативным ядром Rust (`minivpn-core`) и JVM/Android (`VpnService`).

---

## 1. Архитектура воркспейса и распределение ролей

Ядро VPN разделено на узкоспециализированные крейты в рамках единого Rust Workspace:

```mermaid
graph TD
    JVM[Android Java/Kotlin VpnService] <-->|JNI C-ABI| FFI[minivpn-ffi (cdylib)]

    subgraph Rust Core Workspace
        FFI --> IKE[ike]
        FFI --> ESP[esp]
        FFI --> EAP[eap-mschapv2]
        FFI --> CERT[cert-auth]
        FFI --> NAT[nat]
        FFI --> MOBIKE[mobike]
        FFI --> FD[fd-io]

        IKE --> WIRE[ike-wire]
        IKE --> CRYPTO[ike-crypto]
    end
```

### Назначение крейтов:
1. **`minivpn-ffi`** — собирается в единую динамическую библиотеку `libminivpn_ffi.so`. Осуществляет JNI-маршаллинг данных, управление временем жизни объектов и вызов бизнес-логики.
2. **`ike`** — верхний уровень логики обмена IKEv2 (рукопожатия `IKE_SA_INIT`, `IKE_AUTH`, `CREATE_CHILD_SA`, `INFORMATIONAL`). Не имеет собственных сокетов, потоков и состояния.
3. **`esp`** — обработка IPsec ESP туннельного трафика (шифрование, дешифрование, проверка ICV, защита от повторов).
4. **`ike-wire`** — низкоуровневый бинарный парсер и сериализатор структур полезных нагрузок IKEv2 (RFC 7296).
5. **`ike-crypto`** — криптографические функции (PRF, PRF+, деривация ключей `IkeKeys`, `ChildKeys`, работа с алгоритмами шифрования).
6. **`cert-auth`** — парсинг и валидация X.509 сертификатов и цифровых подписей (RFC 7427).
7. **`eap-mschapv2`** — протокол аутентификации EAP-MSCHAPv2 (RFC 2759 / RFC 3079).
8. **`nat`** — определение NAT-T и инкапсуляция UDP (RFC 3948 / RFC 7296 секция 2.23).
9. **`mobike`** — поддержка протокола MOBIKE (RFC 4555).
10. **`fd-io`** — неблокирующий ввод-вывод для системных файловых дескрипторов TUN и сокетов.

---

## 2. Конфигурация JNI Крейта (`crates/minivpn-ffi/Cargo.toml`)

```toml
[package]
name = "minivpn-ffi"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
ike = { path = "../ike" }
esp = { path = "../esp", features = ["aes-gcm", "aes-cbc"] }
ike-crypto = { path = "../ike-crypto" }
cert-auth = { path = "../cert-auth" }
eap-mschapv2 = { path = "../eap-mschapv2" }
nat = { path = "../nat" }
mobike = { path = "../mobike" }
fd-io = { path = "../fd-io" }

jni = { version = "0.21", default-features = false }
```

---

## 3. Полный публичный API для FFI-слоя

### 3.1 Крейт `esp`

#### Ошибки и Перечисления
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    BufferTooSmall,
    SequenceOverflow,
    Replay,
    Integrity,
    Padding,
    Spi,
    Unsupported,
    KeyLength,
    Random,
}
```

#### Структуры данных
```rust
pub struct Header {
    pub spi: u32,
    pub seq: u64,
    pub esn: bool,
}

pub struct Opened<'a> {
    pub next_header: u8,
    pub payload: &'a [u8],
}

impl<'a> Opened<'a> {
    /// Извлекает чистый IP-пакет, отсекая TFC-паддинг при его наличии
    pub fn inner_packet(&self) -> Result<&[u8], Error>;
}
```

#### Трейты
```rust
pub trait Transform {
    fn iv_len(&self) -> usize;
    fn icv_len(&self) -> usize;
    fn block_len(&self) -> usize;
    fn seal(&mut self, header: Header, iv: &mut [u8], data: &mut [u8], icv: &mut [u8]) -> Result<(), Error>;
    fn open(&mut self, header: Header, iv: &[u8], data: &mut [u8], icv: &[u8]) -> Result<(), Error>;
}

pub trait Seal {
    fn packet_len(&self, payload_len: usize) -> Result<usize, Error>;
    fn seal(&mut self, next_header: u8, payload: &[u8], packet: &mut [u8]) -> Result<usize, Error>;
}

pub trait Open {
    fn open<'a>(&mut self, packet: &'a mut [u8]) -> Result<Option<Opened<'a>>, Error>;
}
```

#### Направления SA и Трансформы
```rust
pub const KEYMAT_LEN: usize = 20;

pub struct Builtin { ... }
impl Builtin {
    pub fn new(encr: u16, key_bits: u16, integ: u16, keymat: &[u8]) -> Result<Self, Error>;
}

pub struct Outbound<T> { ... }
impl<T: Transform> Outbound<T> {
    pub fn new(spi: u32, esn: bool, transform: T) -> Result<Self, Error>;
}
impl Outbound<Builtin> {
    pub fn aes128gcm(spi: u32, keymat: &[u8; 20]) -> Result<Self, Error>;
}
impl<T: Transform> Seal for Outbound<T> { ... }

pub struct Inbound<T> { ... }
impl<T: Transform> Inbound<T> {
    pub fn new(spi: u32, esn: bool, transform: T) -> Result<Self, Error>;
    pub fn without_anti_replay(self) -> Self;
}
impl Inbound<Builtin> {
    pub fn aes128gcm(spi: u32, keymat: &[u8; 20]) -> Result<Self, Error>;
}
impl<T: Transform> Open for Inbound<T> { ... }

// Вспомогательные функции
pub fn spi(packet: &[u8]) -> Option<u32>;
pub fn sequence(packet: &[u8]) -> Option<u32>;
```

---

### 3.2 Крейт `ike`

#### Ошибки
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire(ike_wire::Error),
    Crypto(ike_crypto::Error),
    NotOne,
    NotOffered,
    Duplicate,
    Missing,
    SpiLength,
    NotNarrowed,
    TooMany,
    NotReply,
    Attribute,
    BadHeader,
    InvalidKe(u16),
    Peer(u16),
    Incomplete,
    AuthFailed,
    Unsupported,
    BufferTooSmall,
}
```

#### Генератор случайных чисел
```rust
pub trait Random {
    fn fill(&mut self, out: &mut [u8]);
}
```

#### Рукопожатие IKE_SA_INIT (`ike::init`)
```rust
pub mod init {
    pub struct Params<'a> {
        pub dh_group: u16,
        pub spi_i: [u8; 8],
        pub ni: &'a [u8],
        pub public_key: &'a [u8],
    }

    pub struct Handshake {
        pub sa: IkeSa,
        pub ni: [u8; 32],
        pub nr: [u8; 32],
    }

    pub struct Init { ... }
    impl Init {
        pub fn new(rng: &mut dyn Random) -> Self;
        pub fn spi_i(&self) -> &[u8; 8];
        pub fn request(&self, params: &Params, out: &mut [u8]) -> Result<usize, Error>;
        pub fn response(&self, msg: &[u8]) -> Result<Handshake, Error>;
        pub fn cookie<'a>(&self, msg: &'a [u8]) -> Result<Option<&'a [u8]>, Error>;
        pub fn nat_hashes<'a>(&self, msg: &'a [u8]) -> Result<(Option<&'a [u8]>, Option<&'a [u8]>), Error>;
    }
}
```

#### Аутентификация IKE_AUTH (`ike::auth`)
```rust
pub mod auth {
    pub struct Login<'a> {
        pub psk: Option<&'a [u8]>,
        pub mobike: bool,
    }

    pub struct AuthState { ... }
    impl AuthState {
        pub fn new(sa: IkeSa, spi_in: [u8; 4], my_id: &[u8]) -> Result<Self, Error>;
        pub fn first_request(&mut self, login: &Login, real_message1: &[u8], rng: &mut dyn Random, out: &mut [u8]) -> Result<usize, Error>;
        pub fn eap_request(&mut self, message: &[u8], rng: &mut dyn Random, out: &mut [u8]) -> Result<usize, Error>;
        pub fn final_request(&mut self, msk: &[u8], real_message1: &[u8], rng: &mut dyn Random, out: &mut [u8]) -> Result<usize, Error>;
        pub fn reply<'a>(&mut self, msg: &'a mut [u8]) -> Result<Reply<'a>, Error>;
    }

    pub struct Reply<'a> { ... }
    impl<'a> Reply<'a> {
        pub fn auth(&self) -> Result<Option<ike_wire::auth::Auth<'a>>, Error>;
        pub fn eap(&self) -> Result<Option<ike_wire::eap::Eap<'a>>, Error>;
        pub fn certs(&self) -> impl Iterator<Item = &'a [u8]> + 'a;
        pub fn mobike(&self) -> bool;
    }
}
```

#### Виртуальная конфигурация сети (`ike::config`)
```rust
pub mod config {
    pub const MAX_DNS: usize = 3;

    pub struct Lease {
        pub address: [u8; 4],
        pub dns: [[u8; 4]; MAX_DNS],
        pub dns_len: usize,
    }

    pub fn lease(body: &[u8]) -> Result<Lease, Error>;
}
```

---

### 3.3 Дополнительные Крейты

#### `eap-mschapv2`
```rust
pub struct Credentials<'a> {
    pub username: &'a [u8],
    pub password: &'a str,
}

pub enum Packet<'a> {
    Challenge { id: u8, challenge: [u8; 16], name: &'a [u8] },
    Success { id: u8, message: &'a [u8] },
    Failure { id: u8, message: &'a [u8] },
}
impl<'a> Packet<'a> {
    pub fn parse(type_data: &'a [u8]) -> Result<Self, Error>;
}

pub struct Session {
    pub msk: [u8; 64],
}
impl Session {
    pub fn parse(credentials: &Credentials, auth_challenge: [u8; 16], peer_challenge: [u8; 16]) -> Self;
    pub fn write_response(&self, id: u8, username: &[u8], out: &mut [u8]) -> Result<usize, Error>;
    pub fn verify_success(&self, credentials: &Credentials, message: &[u8]) -> Result<(), Error>;
}
```

#### `cert-auth`
```rust
pub struct Cert<'a> {
    pub data: &'a [u8],
}
impl<'a> Cert<'a> {
    pub fn parse(der: &'a [u8]) -> Result<Self, Error>;
}

pub struct Signature<'a> {
    pub alg: SigAlg,
    pub value: &'a [u8],
}
impl<'a> Signature<'a> {
    pub fn parse(method: u8, data: &'a [u8]) -> Result<Self, Error>;
}
```

---

## 4. Паттерны работы с памятью и хендлами в JNI

Для сохранения состояния рукопожатия и туннелирования между вызовами из Java используется безопасная передача сырых указателей через `jlong`:

### Упаковка объекта в `jlong`:
```rust
let session_state = Box::new(my_rust_struct);
let handle: jlong = Box::into_raw(session_state) as jlong;
```

### Безопасное заимствование объекта по хендлу:
```rust
let session = unsafe {
    assert!(!handle.is_null());
    &mut *(handle as *mut MyRustStruct)
};
```

### Явное освобождение памяти (free/destroy):
```rust
#[no_mangle]
pub unsafe extern "system" fn Java_com_minivpn_core_VpnBridge_nativeFreeSession(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle != 0 {
        let _ = Box::from_raw(handle as *mut MyRustStruct);
        // Box автоматически освобождает память при выходе из области видимости
    }
}
```

---

## 5. Варианты организации Сетевого Ввода-Вывода (I/O)

```mermaid
sequenceDiagram
    autonumber
    participant App as Android VpnService (Kotlin)
    participant JNI as minivpn-ffi (Rust)
    participant Core as ike & esp (Rust)

    alt Вариант А: Kotlin I/O (Попакетный вызов)
        App->>JNI: nativeProtectOutbound(ipPacketBytes)
        JNI->>Core: Outbound::seal(...)
        Core-->>JNI: ESP Packet Bytes
        JNI-->>App: byte[] (ESP)
        App->>App: Send via UDP Socket
    else Вариант Б: Rust Native I/O (fd-io)
        App->>JNI: nativeStartTunnel(tunFd, socketFd)
        JNI->>Core: fd-io non-blocking loop
        Core->>Core: Direct TUN <-> ESP <-> Socket
    end
```

### Сравнение подходов:
* **Вариант А (Kotlin I/O)**: Kotlin читает TUN и Сокет, вызывает JNI для `seal` / `open`.
  * *Плюсы*: Проще управляется жизненным циклом Android `VpnService` (`protect(socket)`), реконнектами и обработкой сменами сетей.
* **Вариант Б (Rust `fd-io`)**: В Rust передаются `int fd` TUN-устройства и сокета. Rust читает и пишет напрямую в фоновом потоке.
  * *Плюсы*: Минимальный оверхед на переключение контекста JNI, максимальная пропускная способность.

---

## 6. Пример реализации JNI-моста на Rust (`minivpn-ffi/src/lib.rs`)

```rust
use jni::JNIEnv;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jint, jlong};
use esp::{Outbound, Inbound, Builtin, Seal, Open};

pub struct EspSession {
    outbound: Outbound<Builtin>,
    inbound: Inbound<Builtin>,
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_minivpn_core_VpnBridge_nativeCreateEspSession(
    env: JNIEnv,
    _class: JClass,
    spi_out: jint,
    spi_in: jint,
    keymat_array: JByteArray,
) -> jlong {
    let keymat_bytes = match env.convert_byte_array(&keymat_array) {
        Ok(b) => b,
        Err(_) => return 0,
    };

    if keymat_bytes.len() != 20 {
        return 0;
    }

    let mut keymat = [0u8; 20];
    keymat.copy_from_slice(&keymat_bytes);

    let outbound = match Outbound::aes128gcm(spi_out as u32, &keymat) {
        Ok(o) => o,
        Err(_) => return 0,
    };

    let inbound = match Inbound::aes128gcm(spi_in as u32, &keymat) {
        Ok(i) => i,
        Err(_) => return 0,
    };

    let session = Box::new(EspSession { outbound, inbound });
    Box::into_raw(session) as jlong
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_minivpn_core_VpnBridge_nativeSealOutbound(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    next_header: jint,
    payload_array: JByteArray,
    output_array: JByteArray,
) -> jint {
    if handle == 0 { return -1; }
    let session = &mut *(handle as *mut EspSession);

    let payload = match env.convert_byte_array(&payload_array) {
        Ok(p) => p,
        Err(_) => return -1,
    };

    let mut output_buf = vec![0u8; session.outbound.packet_len(payload.len()).unwrap_or(0)];

    match session.outbound.seal(next_header as u8, &payload, &mut output_buf) {
        Ok(len) => {
            let _ = env.set_byte_array_region(&output_array, 0, bytemuck_cast(&output_buf[..len]));
            len as jint
        }
        Err(_) => -1,
    }
}

fn bytemuck_cast(bytes: &[u8]) -> &[i8] {
    unsafe { core::slice::from_raw_parts(bytes.as_ptr() as *const i8, bytes.len()) }
}
```

---

## 7. Пример Kotlin-обертки на стороне Android

```kotlin
package com.minivpn.core

class VpnBridge {

    external fun nativeCreateEspSession(spiOut: Int, spiIn: Int, keymat: ByteArray): Long
    external fun nativeSealOutbound(handle: Long, nextHeader: Int, payload: ByteArray, output: ByteArray): Int
    external fun nativeOpenInbound(handle: Long, packet: ByteArray, output: ByteArray): Int
    external fun nativeFreeSession(handle: Long)

    companion object {
        init {
            System.loadLibrary("minivpn_ffi")
        }
    }
}
```
