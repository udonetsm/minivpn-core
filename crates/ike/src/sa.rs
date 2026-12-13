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
        let keys = IkeKeys::doit(suite.prf, seed, exchange, suite.alg.key_lens(), &mut buf)?;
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
