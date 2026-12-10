//! Anti-replay sliding window (RFC 4303, section 3.4.3).

use crate::{seq, Error};

/// Window size; 64 is the recommended default (RFC 4303, section 3.4.3).
const SIZE: u32 = 64;

/// Receive window of one SA.
pub(crate) struct Window {
    esn: bool,
    /// Duplicates and old numbers are rejected.
    enabled: bool,
    /// Highest authenticated sequence number.
    top: u64,
    /// Bit `n` is set if `top - n` has been accepted.
    seen: u64,
}

impl Window {
    /// An empty window of a new SA (RFC 4303, section 3.4.3).
    pub(crate) fn new(esn: bool) -> Self {
        Self {
            esn,
            enabled: true,
            top: 0,
            seen: 0,
        }
    }

    /// Stops rejecting replays. The highest number is still tracked for ESN
    /// (RFC 4303, section 3.4.3 and Appendix A2).
    pub(crate) fn disable(&mut self) {
        self.enabled = false;
    }

    /// Checks a received number before decryption and returns its full
    /// value. The window is not changed (RFC 4303, section 3.4.3).
    pub(crate) fn check(&self, low: u32) -> Result<u64, Error> {
        let number = if self.esn {
            seq::infer(self.top, low, SIZE).ok_or(Error::Replay)?
        } else {
            u64::from(low)
        };
        // A sender never transmits zero (RFC 4303, section 3.3.3).
        if number == 0 {
            return Err(Error::Replay);
        }
        if self.enabled && number <= self.top {
            let age = self.top - number;
            if age >= u64::from(SIZE) || self.seen & (1 << age) != 0 {
                return Err(Error::Replay);
            }
        }
        Ok(number)
    }

    /// Records a number returned by `check`. Call only after the ICV has
    /// been verified (RFC 4303, section 3.4.3).
    pub(crate) fn update(&mut self, number: u64) {
        if number > self.top {
            let shift = number - self.top;
            self.seen = if shift < u64::from(SIZE) {
                self.seen << shift
            } else {
                0
            };
            self.seen |= 1;
            self.top = number;
        } else {
            let age = self.top - number;
            if age < u64::from(SIZE) {
                self.seen |= 1 << age;
            }
        }
    }
}
