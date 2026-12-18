//! Retransmission timer of a request, RFC 7296, section 2.4: the same message
//! is sent again with growing timeouts until a response comes or the tries
//! run out.

/// First timeout in milliseconds.
pub const FIRST_MS: u32 = 4000;
/// Number of sends before the peer is declared dead.
pub const TRIES: u32 = 5;

/// Time to wait after send number `attempt` (0 for the first), which is
/// `first_ms` multiplied by 1.8 each time, the base of strongSwan
/// (RFC 7296, section 2.4). Saturates instead of overflowing.
pub fn timeout_ms(first_ms: u32, attempt: u32) -> u32 {
    let mut t = u64::from(first_ms);
    for _ in 0..attempt {
        t = (t * 9 / 5).min(u64::from(u32::MAX));
    }
    t as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 2.4: Retransmission Timers.
    // FIRST_MS MUST be 4000ms, TRIES MUST be 5, attempt 0 timeout MUST equal initial first_ms.
    #[test]
    fn rfc7296_section_2_4_retransmit_constants_and_first_attempt() {
        assert_eq!(FIRST_MS, 4000);
        assert_eq!(TRIES, 5);
        assert_eq!(timeout_ms(FIRST_MS, 0), 4000);
    }

    // RFC 7296, Section 2.4: Retransmission Timeout Backoff.
    // Retransmission timeouts grow with strongSwan's 1.8 multiplier base per attempt.
    #[test]
    fn rfc7296_section_2_4_retransmit_timeout_backoff_calculation() {
        let first = FIRST_MS;
        assert_eq!(timeout_ms(first, 0), 4000);
        assert_eq!(timeout_ms(first, 1), 7200);
        assert_eq!(timeout_ms(first, 2), 12960);
        assert_eq!(timeout_ms(first, 3), 23328);
        assert_eq!(timeout_ms(first, 4), 41990);
    }

    // RFC 7296, Section 2.4: Retransmission Timeout Saturation.
    // timeout_ms MUST saturate at u32::MAX on large attempts to prevent integer overflow.
    #[test]
    fn rfc7296_section_2_4_retransmit_timeout_saturation_overflow_protection() {
        let max_timeout = timeout_ms(u32::MAX, 10);
        assert_eq!(max_timeout, u32::MAX);
    }
}
