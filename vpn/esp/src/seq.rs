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
