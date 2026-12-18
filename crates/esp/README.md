# esp

Standalone `no_std` implementation of ESP (RFC 4303).

| `encr` | key bits | `integ` | keymat octets | RFC |
|---|---|---|---|---|
| 20 (AES-GCM-16) | 128 / 256 | 0 | 20 / 36 | 4106 |
| 12 (AES-CBC) | 128 / 256 | 2 (HMAC-SHA1-96) | 36 / 52 | 3602, 2404 |
| 12 (AES-CBC) | 128 / 256 | 12 (HMAC-SHA256-128) | 48 / 64 | 3602, 4868 |

```rust
use esp::{Builtin, Inbound, Open, Outbound, Seal};

let out = Builtin::new(encr, key_bits, integ, &keymat_out)?;
let mut tx = Outbound::new(spi_out, false, out)?;
let mut packet = vec![0; tx.packet_len(payload.len())?];
let len = tx.seal(next_header, payload, &mut packet)?;

let input = Builtin::new(encr, key_bits, integ, &keymat_in)?;
let mut rx = Inbound::new(spi_in, false, input)?;
if let Some(opened) = rx.open(&mut received)? {
    // Tunnel mode: drops TFC padding.
    let ip = opened.inner_packet()?;
}
```

`None` means a dummy packet. The second argument of `new` enables ESN.

- Anti-replay is on; `without_anti_replay` turns it off.
- Audit (RFC 4303, section 4): on an error log `spi` and `sequence` of the
  packet; the caller adds time and addresses.
- Disable default features to supply your own `Transform`.

The caller handles IP headers, SA selection and keys. A GCM key must never be
reused after a restart.
