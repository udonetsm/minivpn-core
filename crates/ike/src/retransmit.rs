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
