//! Payload bodies written the same way into a clear message and into the
//! content of `SK` (RFC 7296, sections 3.2 to 3.10).

use ike_wire::notify::{self, Notify};
use ike_wire::sa::{self, Offer};
use ike_wire::{ke, nonce, Builder, Chain, Payloads};

use crate::Error;

/// Anything that takes whole payloads: `Builder` for a clear message,
/// `Chain` for the inner payloads of `SK` (RFC 7296, sections 3.2, 3.14).
pub trait Sink {
    /// Appends one payload of type `kind` with body `body`.
    fn put(&mut self, kind: u8, body: &[u8]) -> Result<(), ike_wire::Error>;
}

impl Sink for Builder<'_> {
    fn put(&mut self, kind: u8, body: &[u8]) -> Result<(), ike_wire::Error> {
        self.append(kind, body)
    }
}

impl Sink for Chain<'_> {
    fn put(&mut self, kind: u8, body: &[u8]) -> Result<(), ike_wire::Error> {
        self.append(kind, body)
    }
}

/// Largest payload body written through the helpers: a KE of group 15 is
/// 4 + 384 octets (RFC 7296, section 3.4), the rest is smaller.
const BODY_MAX: usize = 512;

/// Notify without SPI (RFC 7296, section 3.10).
pub fn notify(sink: &mut impl Sink, kind: u16, data: &[u8]) -> Result<(), Error> {
    notify_spi(sink, 0, &[], kind, data)
}

/// Notify with Protocol ID and SPI, as REKEY_SA needs (RFC 7296,
/// sections 1.3.3 and 3.10).
pub fn notify_spi(
    sink: &mut impl Sink,
    protocol: u8,
    spi: &[u8],
    kind: u16,
    data: &[u8],
) -> Result<(), Error> {
    let mut body = [0u8; BODY_MAX];
    let n = Notify {
        protocol,
        kind,
        spi,
        data,
    }
    .write(&mut body)?;
    Ok(sink.put(notify::PAYLOAD, &body[..n])?)
}

/// Nonce payload (RFC 7296, section 3.9).
pub fn nonce(sink: &mut impl Sink, value: &[u8]) -> Result<(), Error> {
    Ok(sink.put(nonce::PAYLOAD, nonce::parse(value)?)?)
}

/// KE payload (RFC 7296, section 3.4).
pub fn ke(sink: &mut impl Sink, group: u16, data: &[u8]) -> Result<(), Error> {
    let mut body = [0u8; BODY_MAX];
    let n = ke::Ke { group, data }.write(&mut body)?;
    Ok(sink.put(ke::PAYLOAD, &body[..n])?)
}

/// SA payload (RFC 7296, section 3.3).
pub fn sa(sink: &mut impl Sink, offers: &[Offer]) -> Result<(), Error> {
    let mut body = [0u8; BODY_MAX];
    let n = sa::write(offers, &mut body)?;
    Ok(sink.put(sa::PAYLOAD, &body[..n])?)
}

/// Fails with the first error notification of a response: the exchange did
/// not succeed (RFC 7296, sections 2.21.2 and 3.10.1). INVALID_KE_PAYLOAD
/// carries the group the peer wants (section 1.2).
pub fn peer_error(payloads: Payloads) -> Result<(), Error> {
    for payload in payloads {
        let payload = payload?;
        if payload.kind != notify::PAYLOAD {
            continue;
        }
        let n = Notify::parse(payload.data)?;
        if !n.is_error() {
            continue;
        }
        return Err(match (n.kind, n.data) {
            (notify::INVALID_KE_PAYLOAD, &[a, b]) => Error::InvalidKe(u16::from_be_bytes([a, b])),
            (kind, _) => Error::Peer(kind),
        });
    }
    Ok(())
}

/// Body of the first status notification of `kind`, if any (RFC 7296,
/// section 3.10).
pub fn find_notify<'a>(payloads: Payloads<'a>, kind: u16) -> Option<Notify<'a>> {
    payloads
        .flatten()
        .filter(|p| p.kind == notify::PAYLOAD)
        .filter_map(|p| Notify::parse(p.data).ok())
        .find(|n| n.kind == kind)
}
