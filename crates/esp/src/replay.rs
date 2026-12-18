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


#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn rfc4303_3_4_3_new_window_accepts_first_packet() {
        // RFC 4303, section 3.4.3: receive counter is initialized to zero;
        // the first packet on an SA has sequence number 1.
        let mut w = Window::new(false);
        assert_eq!(w.check(1).unwrap(), 1);
        w.update(1);
        assert!(matches!(w.check(1), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_check_does_not_update_window() {
        // RFC 4303, section 3.4.3: preliminary sequence check must not
        // modify the receive window before integrity verification.
        let mut w = Window::new(false);
        assert_eq!(w.check(1).unwrap(), 1);
        assert_eq!(w.check(1).unwrap(), 1);
        w.update(1);
        assert!(matches!(w.check(1), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_update_records_authenticated_number() {
        // RFC 4303, section 3.4.3: the window is updated only after the
        // integrity check succeeds.
        let mut w = Window::new(false);
        let n = w.check(7).unwrap();
        assert_eq!(n, 7);
        w.update(n);
        assert!(matches!(w.check(7), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_accepts_out_of_order_within_window() {
        // RFC 4303, section 3.4.3: packets within the receive window that
        // have not been seen are accepted.
        let mut w = Window::new(false);
        let n2 = w.check(2).unwrap();
        assert_eq!(n2, 2);
        w.update(n2);
        let n1 = w.check(1).unwrap();
        assert_eq!(n1, 1);
        w.update(n1);
        assert!(matches!(w.check(1), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_rejects_packet_left_of_window() {
        // RFC 4303, section 3.4.3: packets lower than the left edge of the
        // window are rejected.
        let mut w = Window::new(false);
        let high = w.check(u32::MAX).unwrap();
        assert_eq!(high, u32::MAX as u64);
        w.update(high);
        assert!(matches!(w.check(1), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_disable_accepts_replays() {
        // RFC 4303, section 3.4.3: anti-replay may be disabled per SA; no
        // inbound sequence number replay check is then performed.
        let mut w = Window::new(false);
        let n = w.check(1).unwrap();
        w.update(n);
        w.disable();
        assert_eq!(w.check(1).unwrap(), 1);
    }

    #[test]
    fn rfc4303_appendix_a2_2_esn_infers_next_subspace_on_wrap() {
        // RFC 4303, Appendix A2.2, Case A: when the low-order bits are
        // below the window left edge, the high-order bits are incremented.
        let mut w = Window::new(true);
        w.update(u32::MAX as u64);
        assert_eq!(w.check(0).unwrap(), 1u64 << 32);
    }

    #[test]
    fn rfc4303_appendix_a2_2_disable_keeps_esn_top() {
        // RFC 4303, section 3.4.3 and Appendix A2: disabling anti-replay
        // still tracks the highest number for ESN inference.
        let mut w = Window::new(true);
        w.update(u32::MAX as u64);
        w.disable();
        assert_eq!(w.check(0).unwrap(), 1u64 << 32);
    }

    #[test]
    fn rfc4303_3_4_3_update_blocks_duplicate() {
        // RFC 4303, section 3.4.3: once recorded after successful ICV
        // verification, the same number is rejected as a duplicate.
        let mut w = Window::new(false);
        assert_eq!(w.check(42).unwrap(), 42);
        w.update(42);
        assert!(matches!(w.check(42), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_sequential_updates_track_all() {
        // RFC 4303, section 3.4.3: the window records every accepted
        // sequence number and rejects replays of any of them.
        let mut w = Window::new(false);
        for seq in 1u32..=10 {
            let n = w.check(seq).unwrap();
            assert_eq!(n, seq as u64);
            w.update(n);
        }
        for seq in 1u32..=10 {
            assert!(matches!(w.check(seq), Err(Error::Replay)));
        }
        assert_eq!(w.check(11).unwrap(), 11);
    }

    #[test]
    fn rfc4303_3_4_3_high_sequence_advances_window() {
        // RFC 4303, section 3.4.3: packets to the right of the window
        // shift it forward, dropping old entries.
        let mut w = Window::new(false);
        let n = w.check(1000).unwrap();
        assert_eq!(n, 1000);
        w.update(n);
        // Old packets are below the new window and rejected.
        assert!(matches!(w.check(1), Err(Error::Replay)));
        // The top value is now a duplicate.
        assert!(matches!(w.check(1000), Err(Error::Replay)));
    }

    #[test]
    fn rfc4303_3_4_3_disable_on_fresh_window() {
        // RFC 4303, section 3.4.3: disabling anti-replay at any time
        // turns off all inbound sequence number rejections.
        let mut w = Window::new(false);
        w.disable();
        let n = w.check(1).unwrap();
        w.update(n);
        assert_eq!(w.check(1).unwrap(), 1);
    }

    #[test]
    fn rfc4303_3_4_3_disable_accepts_left_of_window() {
        // RFC 4303, section 3.4.3: with anti-replay disabled, no inbound
        // sequence number check is performed, even for values that would
        // otherwise fall below the window.
        let mut w = Window::new(false);
        w.update(1000);
        w.disable();
        assert_eq!(w.check(1).unwrap(), 1);
    }

    #[test]
    fn rfc4303_appendix_a2_2_esn_same_subspace_returns_low_bits() {
        // RFC 4303, Appendix A2.2: when Seql stays within the current
        // window and no wrap occurred, Seqh equals Th and the returned
        // number equals the low-order bits.
        let mut w = Window::new(true);
        w.update(50);
        assert_eq!(w.check(51).unwrap(), 51);
    }

    #[test]
    fn rfc4303_appendix_a2_2_esn_case_b_after_wrap() {
        // RFC 4303, Appendix A2.2, Case B: when the window spans two
        // subspaces, a Seql above Tl maps to the current subspace (Th).
        let mut w = Window::new(true);
        // Fill up to the end of subspace 0.
        w.update(u32::MAX as u64);
        // Seql = 0 must be inferred as subspace 1.
        let inferred = w.check(0).unwrap();
        assert_eq!(inferred, 1u64 << 32);
        w.update(inferred);
        // Tl is now 0, Th is 1: Case B. Seql = 10 is above Tl and maps
        // into the current subspace.
        assert_eq!(w.check(10).unwrap(), (1u64 << 32) + 10);
    }

    #[test]
    fn rfc4303_appendix_a2_2_esn_high_order_inferred_across_wraps() {
        // RFC 4303, Appendix A2: the high-order half (Seqh) is derived
        // from the highest authenticated number and the window position.
        let mut w = Window::new(true);
        w.update(u32::MAX as u64);
        let inferred = w.check(0).unwrap();
        assert_eq!(inferred, 1u64 << 32);
        w.update(inferred);
        // Continue inside subspace 1: Seql values above Tl belong to Th=1.
        assert_eq!(w.check(1).unwrap(), (1u64 << 32) + 1);
        assert_eq!(w.check(50).unwrap(), (1u64 << 32) + 50);
    }
}