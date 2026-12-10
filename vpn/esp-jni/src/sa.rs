//! One pair of ESP SAs with the drop counters of the Java `Esp` class.
//! No JNI types here.

use std::sync::{
    atomic::{AtomicU32, Ordering::Relaxed},
    Mutex,
};

use esp::{Builtin, Error, Inbound, Open, Outbound, Seal};

/// Next Header of IPv4 in tunnel mode (RFC 4303, section 2.6).
const IPV4: u8 = 4;

/// Sending and receiving SA; each direction has its own lock.
pub(crate) struct Sa {
    tx: Mutex<Outbound<Builtin>>,
    rx: Mutex<Inbound<Builtin>>,
    spi: AtomicU32,
    replay: AtomicU32,
    icv: AtomicU32,
    format: AtomicU32,
}

impl Sa {
    /// Creates both directions without ESN (RFC 7296, section 2.17).
    pub(crate) fn new(
        (encr, key_bits, integ): (u16, u16, u16),
        (keymat_out, keymat_in): (&[u8], &[u8]),
        (spi_out, spi_in): (u32, u32),
    ) -> Result<Self, Error> {
        let out = Builtin::new(encr, key_bits, integ, keymat_out)?;
        let input = Builtin::new(encr, key_bits, integ, keymat_in)?;
        Ok(Self {
            tx: Mutex::new(Outbound::new(spi_out, false, out)?),
            rx: Mutex::new(Inbound::new(spi_in, false, input)?),
            spi: AtomicU32::new(0),
            replay: AtomicU32::new(0),
            icv: AtomicU32::new(0),
            format: AtomicU32::new(0),
        })
    }

    /// Wraps an IPv4 packet; `None` if no packet can be built, for example
    /// when sequence numbers are exhausted (RFC 4303, section 3.3.3).
    pub(crate) fn wrap(&self, ip: &[u8]) -> Option<Vec<u8>> {
        let mut tx = self.tx.lock().ok()?;
        let mut packet = vec![0; tx.packet_len(ip.len()).ok()?];
        let len = tx.doit(IPV4, ip, &mut packet).ok()?;
        packet.truncate(len);
        Some(packet)
    }

    /// Returns the inner IPv4 packet; drops are counted, dummy packets are
    /// silent (RFC 4303, section 2.6).
    pub(crate) fn unwrap(&self, packet: &mut [u8]) -> Option<Vec<u8>> {
        let mut rx = self.rx.lock().ok()?;
        let counter = match rx.doit(packet) {
            Ok(None) => return None,
            Ok(Some(opened)) => match opened.inner_packet() {
                // TFC padding is already cut (RFC 4303, section 2.7).
                Ok(ip) if opened.next_header == IPV4 => return Some(ip.to_vec()),
                _ => &self.format,
            },
            Err(Error::Spi) => &self.spi,
            Err(Error::Replay) => &self.replay,
            Err(Error::Integrity) => &self.icv,
            Err(_) => &self.format,
        };
        counter.fetch_add(1, Relaxed);
        None
    }

    /// Drop diagnostics in the format of the Java class.
    pub(crate) fn drops(&self) -> String {
        format!(
            "dropSpi={} dropReplay={} dropIcv={} dropFmt={}",
            self.spi.load(Relaxed),
            self.replay.load(Relaxed),
            self.icv.load(Relaxed),
            self.format.load(Relaxed),
        )
    }
}
