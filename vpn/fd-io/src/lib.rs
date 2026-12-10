//! Reading and writing IP packets on an open file descriptor of a tunnel
//! device: the Linux and Android tun device, or the macOS and iOS utun, whose
//! packets carry a 4-octet address family in front.
//!
//! The descriptor stays the caller's: it is never closed here.
#![cfg(unix)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{FromRawFd, RawFd};

/// Length of the utun address family prefix.
const PREFIX_LEN: usize = 4;
/// AF_INET on every BSD, in network byte order.
const AF_INET: u8 = 2;
/// AF_INET6 on macOS and iOS, in network byte order.
const AF_INET6: u8 = 30;

/// A borrowed descriptor of a tunnel device.
#[derive(Debug)]
pub struct Tun {
    file: ManuallyDrop<File>,
    prefix: bool,
}

impl Tun {
    /// Wraps `fd`. `prefix` is true for utun (macOS, iOS), whose reads and
    /// writes carry the 4-octet address family.
    ///
    /// # Safety
    /// `fd` must be an open descriptor that stays open while the `Tun` is
    /// used. It is not closed when the `Tun` is dropped.
    pub unsafe fn new(fd: RawFd, prefix: bool) -> Self {
        Tun {
            file: ManuallyDrop::new(File::from_raw_fd(fd)),
            prefix,
        }
    }

    /// Reads one IP packet into `buf` and returns its size. With a prefix
    /// `buf` must have 4 octets of room beyond the packet; the prefix is
    /// removed. Zero means the device is closed.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (&*self.file).read(buf)?;
        if !self.prefix || n == 0 {
            return Ok(n);
        }
        if n < PREFIX_LEN {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf.copy_within(PREFIX_LEN..n, 0);
        Ok(n - PREFIX_LEN)
    }

    /// Writes one IP packet; with a prefix the address family is derived from
    /// the IP version of the packet.
    pub fn write(&self, packet: &[u8]) -> io::Result<usize> {
        if !self.prefix {
            return (&*self.file).write(packet);
        }
        let family = match packet.first().map(|b| b >> 4) {
            Some(4) => AF_INET,
            Some(6) => AF_INET6,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let mut framed = Vec::with_capacity(PREFIX_LEN + packet.len());
        framed.extend_from_slice(&[0, 0, 0, family]);
        framed.extend_from_slice(packet);
        let n = (&*self.file).write(&framed)?;
        Ok(n.saturating_sub(PREFIX_LEN))
    }
}
