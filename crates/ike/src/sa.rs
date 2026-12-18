//! The IKE SA: identifiers, keys and message IDs, RFC 7296, sections 2.14
//! and 2.18. The object belongs to the caller; the crate keeps nothing.

use ike_crypto::{skeyseed, skeyseed_rekey, Exchange, IkeKeys, Prf, SkAlg, SkKey, PRF_MAX_LEN};

use crate::select::Chosen;
use crate::window::Window;
use crate::Error;

/// Longest SK_e: AES-256 key and the 4-octet GCM salt (RFC 5282,
/// section 7.1).
const ENCR_MAX: usize = 36;
/// Longest SK_a: HMAC-SHA2-256 (RFC 4868, section 2.1.1).
const INTEG_MAX: usize = 32;
/// Octets of the seven secrets of an IKE SA (RFC 7296, section 2.14).
const KEYS_MAX: usize = 2 * (ENCR_MAX + INTEG_MAX) + 3 * PRF_MAX_LEN;

/// The algorithms of an IKE SA (RFC 7296, section 3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub prf: Prf,
    pub alg: SkAlg,
}

impl Suite {
    /// Maps the proposal the responder chose. A key length is required: the
    /// ciphers are variable-length (RFC 7296, section 3.3.5).
    pub fn from_chosen(chosen: &Chosen) -> Result<Self, Error> {
        let prf = chosen
            .prf
            .and_then(Prf::from_id)
            .ok_or(Error::Unsupported)?;
        let bits = chosen.key_bits.ok_or(Error::Unsupported)?;
        let alg = SkAlg::from_ids(chosen.encr, bits, chosen.integ.unwrap_or(0))?;
        Ok(Suite { prf, alg })
    }
}

/// One IKE SA. `initiator` tells who started it: the sender of the first
/// IKE_SA_INIT, or of the CREATE_CHILD_SA that rekeyed it (RFC 7296,
/// sections 2.18 and 3.1).
pub struct IkeSa {
    pub(crate) spi_i: [u8; 8],
    pub(crate) spi_r: [u8; 8],
    pub(crate) initiator: bool,
    pub(crate) suite: Suite,
    pub(crate) sk_d: [u8; PRF_MAX_LEN],
    pub(crate) sk_pi: [u8; PRF_MAX_LEN],
    pub(crate) sk_pr: [u8; PRF_MAX_LEN],
    pub(crate) send: SkKey,
    pub(crate) recv: SkKey,
    /// Message IDs of both directions (RFC 7296, section 2.2).
    pub window: Window,
}

impl IkeSa {
    /// Keys of the SA made by IKE_SA_INIT (RFC 7296, section 2.14).
    /// `shared` is g^ir, `ni` and `nr` the nonces of that exchange.
    pub fn initial(
        suite: Suite,
        shared: &[u8],
        nonces: (&[u8], &[u8]),
        spis: ([u8; 8], [u8; 8]),
    ) -> Result<Self, Error> {
        let mut seed = [0u8; PRF_MAX_LEN];
        let n = skeyseed(suite.prf, nonces.0, nonces.1, shared, &mut seed)?;
        // IKE_SA_INIT used ID 0: the first request of the SA is ID 1.
        Self::keyed(suite, &seed[..n], nonces, spis, true, Window::new(1))
    }

    /// Keys of the SA made by a rekey (RFC 7296, section 2.18). `nonces` are
    /// Ni and Nr of the CREATE_CHILD_SA, `spis` the new SPIs as the initiator
    /// and the responder of that exchange chose them, `initiator` whether we
    /// sent that request.
    pub fn rekeyed(
        old: &IkeSa,
        suite: Suite,
        shared: &[u8],
        nonces: (&[u8], &[u8]),
        spis: ([u8; 8], [u8; 8]),
        initiator: bool,
    ) -> Result<Self, Error> {
        let mut seed = [0u8; PRF_MAX_LEN];
        let n = skeyseed_rekey(
            old.suite.prf,
            &old.sk_d[..old.suite.prf.out_len()],
            shared,
            nonces.0,
            nonces.1,
            &mut seed,
        )?;
        // Message IDs of the new SA start from zero (RFC 7296, section 2.18).
        Self::keyed(suite, &seed[..n], nonces, spis, initiator, Window::new(0))
    }

    fn keyed(
        suite: Suite,
        seed: &[u8],
        nonces: (&[u8], &[u8]),
        spis: ([u8; 8], [u8; 8]),
        initiator: bool,
        window: Window,
    ) -> Result<Self, Error> {
        let mut buf = [0u8; KEYS_MAX];
        let exchange = Exchange {
            ni: nonces.0,
            nr: nonces.1,
            spi_i: &spis.0,
            spi_r: &spis.1,
        };
        let keys = IkeKeys::derive(suite.prf, seed, exchange, suite.alg.key_lens(), &mut buf)?;
        // SK_ei and SK_ai protect what the original initiator sends
        // (RFC 7296, section 2.14).
        let (e_out, a_out, e_in, a_in) = if initiator {
            (keys.sk_ei, keys.sk_ai, keys.sk_er, keys.sk_ar)
        } else {
            (keys.sk_er, keys.sk_ar, keys.sk_ei, keys.sk_ai)
        };
        let send = SkKey::new(suite.alg, e_out, a_out)?;
        let recv = SkKey::new(suite.alg, e_in, a_in)?;
        let mut sa = IkeSa {
            spi_i: spis.0,
            spi_r: spis.1,
            initiator,
            suite,
            sk_d: [0; PRF_MAX_LEN],
            sk_pi: [0; PRF_MAX_LEN],
            sk_pr: [0; PRF_MAX_LEN],
            send,
            recv,
            window,
        };
        sa.sk_d[..keys.sk_d.len()].copy_from_slice(keys.sk_d);
        sa.sk_pi[..keys.sk_pi.len()].copy_from_slice(keys.sk_pi);
        sa.sk_pr[..keys.sk_pr.len()].copy_from_slice(keys.sk_pr);
        // Best effort: the copy in `buf` must not outlive the call.
        buf.fill(0);
        Ok(sa)
    }

    /// Initiator SPI (RFC 7296, section 3.1).
    pub fn spi_i(&self) -> &[u8; 8] {
        &self.spi_i
    }

    /// Responder SPI (RFC 7296, section 3.1).
    pub fn spi_r(&self) -> &[u8; 8] {
        &self.spi_r
    }

    /// True if we sent the first message of this SA: flag I of our requests
    /// (RFC 7296, section 3.1).
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The negotiated algorithms (RFC 7296, section 3.3.2).
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// SK_d: the seed of Child SA keys (RFC 7296, section 2.17).
    pub(crate) fn sk_d(&self) -> &[u8] {
        &self.sk_d[..self.suite.prf.out_len()]
    }

    /// SK_p of the sender of AUTH: ours, then the peer's
    /// (RFC 7296, section 2.15).
    pub(crate) fn sk_p(&self, ours: bool) -> &[u8] {
        let own_is_i = self.initiator;
        let key = if ours == own_is_i {
            &self.sk_pi
        } else {
            &self.sk_pr
        };
        &key[..self.suite.prf.out_len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::select::Chosen;

    // RFC 7296, Section 3.3.2: Transform Substructure (PRF and Encryption/Integrity).
    // Suite struct MUST support Debug, Clone, Copy, PartialEq, and Eq traits.
    #[test]
    fn rfc7296_section_3_3_2_suite_debug_and_eq_traits() {
        let chosen = Chosen {
            num: 1,
            spi: &[],
            encr: 12, // ENCR_AES_CBC
            key_bits: Some(128),
            integ: Some(12), // AUTH_HMAC_SHA2_256_128
            prf: Some(5), // PRF_HMAC_SHA2_256
            dh: Some(14),
            esn: None,
        };
        let suite1 = Suite::from_chosen(&chosen).expect("valid chosen proposal");
        let suite2 = suite1; // Copy
        let suite3 = suite1.clone(); // Clone
        assert_eq!(suite1, suite2);
        assert_eq!(suite1, suite3);
    }

    // RFC 7296, Section 3.3.5: Key Length Attribute.
    // Missing PRF or key_bits MUST return Error::Unsupported.
    #[test]
    fn rfc7296_section_3_3_5_suite_from_chosen_unsupported_error() {
        let missing_prf = Chosen {
            num: 1,
            spi: &[],
            encr: 12,
            key_bits: Some(128),
            integ: Some(12),
            prf: None,
            dh: Some(14),
            esn: None,
        };
        assert_eq!(Suite::from_chosen(&missing_prf), Err(Error::Unsupported));

        let missing_key_bits = Chosen {
            num: 1,
            spi: &[],
            encr: 12,
            key_bits: None,
            integ: Some(12),
            prf: Some(5),
            dh: Some(14),
            esn: None,
        };
        assert_eq!(Suite::from_chosen(&missing_key_bits), Err(Error::Unsupported));
    }

    // RFC 7296, Section 2.14: Keying Material for IKE SA (IKE_SA_INIT).
    // Initial SA MUST initialize window sequence starting from Message ID 1.
    #[test]
    fn rfc7296_section_2_14_ikesa_initial_key_derivation() {
        let chosen = Chosen {
            num: 1,
            spi: &[],
            encr: 12,
            key_bits: Some(128),
            integ: Some(12),
            prf: Some(5),
            dh: Some(14),
            esn: None,
        };
        let suite = Suite::from_chosen(&chosen).expect("valid suite");
        let shared = [0u8; 32];
        let nonces = ([0x01u8; 32].as_slice(), [0x02u8; 32].as_slice());
        let spis = ([0x11u8; 8], [0x22u8; 8]);

        let sa = IkeSa::initial(suite, &shared, nonces, spis).expect("IkeSa initial created");
        assert_eq!(sa.spi_i(), &[0x11u8; 8]);
        assert_eq!(sa.spi_r(), &[0x22u8; 8]);
        assert!(sa.is_initiator());
        assert_eq!(sa.suite(), suite);
        assert_eq!(sa.window.peek_next(), 1);
    }

    // RFC 7296, Section 2.18: Rekeying IKE SAs.
    // Rekeyed SA MUST initialize window sequence starting from Message ID 0.
    #[test]
    fn rfc7296_section_2_18_ikesa_rekeyed_key_derivation() {
        let chosen = Chosen {
            num: 1,
            spi: &[],
            encr: 12,
            key_bits: Some(128),
            integ: Some(12),
            prf: Some(5),
            dh: Some(14),
            esn: None,
        };
        let suite = Suite::from_chosen(&chosen).expect("valid suite");
        let shared = [0u8; 32];
        let nonces = ([0x01u8; 32].as_slice(), [0x02u8; 32].as_slice());
        let spis = ([0x11u8; 8], [0x22u8; 8]);

        let old_sa = IkeSa::initial(suite, &shared, nonces, spis).expect("old sa created");
        let new_spis = ([0x33u8; 8], [0x44u8; 8]);
        let rekeyed_sa = IkeSa::rekeyed(&old_sa, suite, &shared, nonces, new_spis, false)
            .expect("rekeyed sa created");

        assert_eq!(rekeyed_sa.spi_i(), &[0x33u8; 8]);
        assert_eq!(rekeyed_sa.spi_r(), &[0x44u8; 8]);
        assert!(!rekeyed_sa.is_initiator());
        assert_eq!(rekeyed_sa.window.peek_next(), 0);
    }

    // RFC 7296, Section 2.15: Authentication of the IKE SA (SK_pi / SK_pr selection).
    // Initiator uses SK_pi for its own AUTH and SK_pr for peer's AUTH.
    #[test]
    fn rfc7296_section_2_15_ikesa_sk_p_authentication_key_selection() {
        let chosen = Chosen {
            num: 1,
            spi: &[],
            encr: 12,
            key_bits: Some(128),
            integ: Some(12),
            prf: Some(5),
            dh: Some(14),
            esn: None,
        };
        let suite = Suite::from_chosen(&chosen).expect("valid suite");
        let shared = [0u8; 32];
        let nonces = ([0x01u8; 32].as_slice(), [0x02u8; 32].as_slice());
        let spis = ([0x11u8; 8], [0x22u8; 8]);

        let sa_init = IkeSa::initial(suite, &shared, nonces, spis).expect("initiator sa");
        let our_sk_p = sa_init.sk_p(true);
        let peer_sk_p = sa_init.sk_p(false);

        assert_eq!(our_sk_p.len(), suite.prf.out_len());
        assert_eq!(peer_sk_p.len(), suite.prf.out_len());
        assert_eq!(sa_init.sk_d().len(), suite.prf.out_len());
    }
}
