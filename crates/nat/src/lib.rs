//! NAT traversal of IKEv2 and ESP: UDP encapsulation on port 4500
//! (RFC 3948, sections 2.1 to 2.3 and 3.1) and NAT detection hashes
//! (RFC 7296, section 2.23).
//!
//! Bytes only: the caller owns the sockets and the timer. Keepalives are sent
//! by the caller every few seconds as `KEEPALIVE` (RFC 3948, section 4).
#![no_std]
#![forbid(unsafe_code)]

mod hash;

/// UDP port of IKE without encapsulation (RFC 7296, section 2.23).
pub const PORT_IKE: u16 = 500;
/// UDP port of IKE and ESP when a NAT may be on the path
/// (RFC 7296, section 2.23; RFC 3948, section 2.1).
pub const PORT_NAT: u16 = 4500;
/// The NAT keepalive: one octet 0xFF (RFC 3948, section 2.2).
pub const KEEPALIVE: [u8; 1] = [0xff];

/// Length of the Non-ESP Marker (RFC 7296, section 3.1).
const MARKER_LEN: usize = 4;

/// Errors of encapsulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A datagram is too short to be IKE or ESP (RFC 3948, section 2.2).
    Malformed,
    /// The output buffer is too small.
    BufferTooSmall,
}

/// A datagram received on port 4500, sorted by its first octets
/// (RFC 3948, section 2.2; RFC 7296, section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A keepalive of the peer: ignored.
    Keepalive,
    /// An IKE message without the Non-ESP Marker.
    Ike(&'a [u8]),
    /// An ESP packet, starting with its SPI.
    Esp(&'a [u8]),
}

/// Sorts a datagram of port 4500: four zero octets are the Non-ESP Marker,
/// which no ESP SPI may equal (RFC 3948, section 2.2; RFC 4303,
/// section 2.1).
pub fn classify(datagram: &[u8]) -> Result<Datagram<'_>, Error> {
    match datagram {
        [0xff] => Ok(Datagram::Keepalive),
        [0, 0, 0, 0, ike @ ..] => Ok(Datagram::Ike(ike)),
        d if d.len() >= MARKER_LEN => Ok(Datagram::Esp(d)),
        _ => Err(Error::Malformed),
    }
}

/// Writes `message` behind a Non-ESP Marker and returns the size
/// (RFC 7296, section 3.1). Messages sent from port 500 have no marker.
pub fn wrap_ike(message: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let len = MARKER_LEN
        .checked_add(message.len())
        .ok_or(Error::BufferTooSmall)?;
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    out[..MARKER_LEN].fill(0);
    out[MARKER_LEN..].copy_from_slice(message);
    Ok(len)
}

/// Data of a NAT_DETECTION_SOURCE_IP or NAT_DETECTION_DESTINATION_IP
/// notification: SHA-1 of both SPIs, the address (4 or 16 octets) and the
/// port (RFC 7296, section 2.23).
pub fn detection_hash(spi_i: &[u8; 8], spi_r: &[u8; 8], address: &[u8], port: u16) -> [u8; 20] {
    hash::sha1(&[spi_i, spi_r, address, &port.to_be_bytes()])
}

/// True if a received notification data equals the hash computed for the
/// real address: no NAT between the peers on that side
/// (RFC 7296, section 2.23).
pub fn same(computed: &[u8; 20], received: &[u8]) -> bool {
    computed.as_slice() == received
}
