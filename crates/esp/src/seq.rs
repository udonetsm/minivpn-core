//! Sequence numbers (RFC 4303, sections 2.2, 3.3.3 and Appendix A).

use crate::Error;

/// Outbound sequence number counter.
pub(crate) struct Counter {
    last: u64,
    max: u64,
}

impl Counter {
    /// A counter of a new SA starts at zero (RFC 4303, section 3.3.3).
    pub(crate) fn new(esn: bool) -> Self {
        let max = if esn { u64::MAX } else { u64::from(u32::MAX) };
        Self { last: 0, max }
    }

    /// Returns the next number and never cycles (RFC 4303, section 3.3.3).
    pub(crate) fn next(&mut self) -> Result<u64, Error> {
        if self.last >= self.max {
            return Err(Error::SequenceOverflow);
        }
        self.last += 1;
        Ok(self.last)
    }
}

/// Recovers a 64-bit number from its low-order half, given the highest
/// authenticated number and the window size (RFC 4303, Appendix A2).
/// Returns `None` if the result would fall outside the 64-bit space.
pub(crate) fn infer(top: u64, low: u32, window: u32) -> Option<u64> {
    let top_low = top as u32;
    let top_high = (top >> 32) as u32;
    // Low-order half of the left edge of the window.
    let bottom = top_low.wrapping_sub(window - 1);

    let high = if top_low >= window - 1 {
        // Case A: the window lies within one subspace.
        if low >= bottom {
            top_high
        } else {
            top_high.checked_add(1)?
        }
    } else if low >= bottom {
        // Case B: the window spans two subspaces.
        top_high.checked_sub(1)?
    } else {
        top_high
    };
    Some((u64::from(high) << 32) | u64::from(low))
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn rfc4303_2_2_counter_new_starts_at_zero_first_next_is_one() {
        // RFC 4303 Section 2.2 and Section 3.3.3: the sender counter is
        // initialized to 0 when an SA is established; the first packet has
        // sequence number 1.
        let mut c = Counter::new(false);
        assert_eq!(c.next().unwrap(), 1);
    }

    #[test]
    fn rfc4303_3_3_3_counter_increments_by_one_per_packet() {
        // RFC 4303 Section 3.3.3: the sender increments the sequence number
        // counter for each transmitted packet.
        let mut c = Counter::new(false);
        assert_eq!(c.next().unwrap(), 1);
        assert_eq!(c.next().unwrap(), 2);
        assert_eq!(c.next().unwrap(), 3);
    }

    #[test]
    fn rfc4303_2_2_1_esn_counter_crosses_32_bit_boundary() {
        // RFC 4303 Section 2.2.1 and Section 3.3.3: ESN maintains a 64-bit
        // sequence number counter; only the low-order 32 bits are transmitted.
        let mut c = Counter {
            last: u32::MAX as u64,
            max: u64::MAX,
        };
        assert_eq!(c.next().unwrap(), 0x1_0000_0000);
    }

    #[test]
    fn rfc4303_3_3_3_non_esn_counter_rejects_overflow() {
        // RFC 4303 Section 3.3.3: with anti-replay enabled the sender MUST NOT
        // send a packet that would cause the 32-bit sequence number to cycle.
        let mut c = Counter {
            last: u32::MAX as u64,
            max: u32::MAX as u64,
        };
        assert!(matches!(c.next(), Err(Error::SequenceOverflow)));
    }

    #[test]
    fn rfc4303_3_3_3_esn_counter_rejects_64_bit_overflow() {
        // RFC 4303 Section 2.2.1 and Section 3.3.3: the ESN counter must not
        // cycle in the 64-bit sequence number space.
        let mut c = Counter {
            last: u64::MAX,
            max: u64::MAX,
        };
        assert!(matches!(c.next(), Err(Error::SequenceOverflow)));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_same_subspace() {
        // RFC 4303 Appendix A2.2, Case A: Tl >= W-1 and Seql >= Bl
        // => Seqh = Th.
        assert_eq!(infer(10, 8, 4), Some(8));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_next_subspace() {
        // RFC 4303 Appendix A2.2, Case A: Tl >= W-1 and Seql < Bl
        // => Seqh = Th + 1.
        assert_eq!(infer(10, 5, 4), Some((1u64 << 32) | 5));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_b_previous_subspace() {
        // RFC 4303 Appendix A2.2, Case B: Tl < W-1 and Seql >= Bl
        // => Seqh = Th - 1.
        let top = (5u64 << 32) | 5;
        let low = 0xFFFF_FFFEu32;
        let expected = (4u64 << 32) | low as u64;
        assert_eq!(infer(top, low, 10), Some(expected));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_b_same_subspace() {
        // RFC 4303 Appendix A2.2, Case B: Tl < W-1 and Seql < Bl
        // => Seqh = Th.
        let top = (5u64 << 32) | 5;
        assert_eq!(infer(top, 2, 10), Some((5u64 << 32) | 2));
    }

    #[test]
    fn rfc4303_a2_2_infer_rejects_overflow_above_64_bits() {
        // RFC 4303 Appendix A2.2: a result outside the 64-bit sequence number
        // space is invalid.
        let top = (u32::MAX as u64) << 32 | 10;
        assert_eq!(infer(top, 5, 4), None);
    }

    #[test]
    fn rfc4303_a2_2_infer_rejects_underflow_below_64_bits() {
        // RFC 4303 Appendix A2.2: a result outside the 64-bit sequence number
        // space is invalid.
        let top = 5u64; // Th = 0, Tl = 5, Case B with W = 10
        let low = 0xFFFF_FFFEu32;
        assert_eq!(infer(top, low, 10), None);
    }

        #[test]
    fn rfc4303_2_2_1_esn_counter_new_starts_at_zero_first_next_is_one() {
        // RFC 4303 Section 2.2.1 and Section 3.3.3: the ESN counter is
        // initialized to 0; the first packet has sequence number 1.
        let mut c = Counter::new(true);
        assert_eq!(c.next().unwrap(), 1);
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_boundary_tl_equals_w_minus_one() {
        // RFC 4303 Appendix A2.2: Case A applies when Tl >= W - 1
        // (boundary inclusive). Tl = 3, W = 4 => Bl = 0, so any Seql
        // in [0, 3] stays in the same subspace.
        assert_eq!(infer(3, 0, 4), Some(0));
        assert_eq!(infer(3, 3, 4), Some(3));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_seql_equals_bl_same_subspace() {
        // RFC 4303 Appendix A2.2, Case A: Seql == Bl uses Seqh = Th.
        // Tl = 10, W = 4 => Bl = 7.
        assert_eq!(infer(10, 7, 4), Some(7));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_seql_equals_tl_same_subspace() {
        // RFC 4303 Appendix A2.2, Case A: Seql == Tl is inside the window
        // and uses Seqh = Th.
        assert_eq!(infer(10, 10, 4), Some(10));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_b_seql_equals_bl_previous_subspace() {
        // RFC 4303 Appendix A2.2, Case B: Seql == Bl uses Seqh = Th - 1.
        // Tl = 2, W = 4 => Bl = 2^32 - 1. Seql = 0xFFFFFFFF >= Bl.
        let top = (3u64 << 32) | 2;
        assert_eq!(infer(top, 0xFFFF_FFFF, 4), Some((2u64 << 32) | 0xFFFF_FFFF));
    }

        #[test]
    fn rfc4303_a2_2_infer_case_b_seql_equals_tl_same_subspace() {
        // RFC 4303 Appendix A2.2, Case B: Seql == Tl (top of window) and
        // Seql < Bl => Seqh = Th.
        // Tl = 5, W = 10 => W-1 = 9; Tl < 9 => Case B; Bl = 5 - 10 + 1
        // wraps to 0xFFFFFFFC. Seql = 5 < Bl.
        let top = (5u64 << 32) | 5;
        assert_eq!(infer(top, 5, 10), Some((5u64 << 32) | 5));
    }

    #[test]
    fn rfc4303_a2_2_infer_case_a_seql_beyond_top_same_subspace() {
        // RFC 4303 Appendix A2.2, Case A: Seql > Tl (packet beyond the
        // window top, new highest in same subspace) => Seqh = Th.
        // Tl = 10, W = 4 => Case A (Tl >= W-1), Bl = 7. Seql = 11 > Tl.
        assert_eq!(infer(10, 11, 4), Some(11));
    }

    #[test]
    fn rfc4303_3_4_3_infer_handles_minimum_window_32() {
        // RFC 4303 Section 3.4.3: a minimum window size of 32 packets MUST
        // be supported. Tl = 100, W = 32 => Case A (Tl >= 31), Bl = 69.
        assert_eq!(infer(100, 69, 32), Some(69)); // Seql == Bl
        assert_eq!(infer(100, 100, 32), Some(100)); // Seql == Tl
        assert_eq!(infer(100, 68, 32), Some((1u64 << 32) | 68)); // Seql < Bl, next subspace
    }
}