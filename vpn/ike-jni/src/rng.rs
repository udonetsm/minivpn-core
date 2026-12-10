//! The random source of `ike::Random`: the operating system, as in `esp`
//! (RFC 7296, sections 2.6, 2.10, 2.12 and 3.14 need unpredictable octets).

/// Operating system random octets; holds no state.
pub(crate) struct Os;

impl ike::Random for Os {
    fn fill(&mut self, out: &mut [u8]) {
        // A failing source must not return (see `ike::Random`).
        getrandom::getrandom(out).expect("random source failed");
    }
}
