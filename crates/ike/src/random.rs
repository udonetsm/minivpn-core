//! Random octets, supplied by the caller. The crate has no random source of
//! its own: every operating system has a different one.

/// Source of cryptographically secure random octets.
///
/// Used for SPIs (RFC 7296, section 2.6), nonces (section 2.10), private
/// Diffie-Hellman values (section 2.12) and initialization vectors
/// (section 3.14).
pub trait Random {
    /// Fills all of `out`. A failing source must not return: the caller
    /// aborts or panics, as predictable keys are worse than no tunnel.
    fn fill(&mut self, out: &mut [u8]);
}
