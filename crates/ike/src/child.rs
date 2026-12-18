//! Child SAs: their keys (RFC 7296, section 2.17) and their rekey with
//! CREATE_CHILD_SA, both as the initiator and as the responder
//! (sections 1.3.3 and 2.8).

use ike_crypto::{ChildKeys, ChildSeed, DhGroup, SkAlg};
use ike_wire::notify::{self, Notify};
use ike_wire::sa::{self as wire_sa, Offer, Transform};
use ike_wire::{ke::Ke, nonce, ts as wire_ts};

use crate::accept;
use crate::emit;
use crate::offers;
use crate::protect::{self, Answer, Kind, Opened, CREATE_CHILD_SA};
use crate::random::Random;
use crate::rekey::RekeyNonces;
use crate::sa::IkeSa;
use crate::select;
use crate::ts;
use crate::window::Request;
use crate::Error;

/// Octets of KEYMAT of one ESP pair, at most: AES-256 key and salt, and the
/// HMAC-SHA2-256 key, in both directions (RFC 7296, section 2.17).
pub const KEYMAT_MAX: usize = 2 * (36 + 32);
/// Longest public value or shared secret of the groups in use: group 15
/// (RFC 3526, section 4).
const DH_MAX: usize = 384;
/// Octets of a private DH value, at most (RFC 3526, section 8).
const PRIVATE_MAX: usize = 40;
/// Octets of our nonce (RFC 7296, section 3.9).
const NONCE_LEN: usize = 32;

/// The algorithms of an ESP SA, as `esp::Builtin::new` takes them
/// (RFC 7296, section 3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cipher {
    pub encr: u16,
    pub key_bits: u16,
    /// Zero with an AEAD cipher.
    pub integ: u16,
}

/// A Child SA: SPIs, algorithms and keys. The keys are the caller's to wipe.
#[derive(Clone)]
pub struct ChildSa {
    pub spi_out: [u8; 4],
    pub spi_in: [u8; 4],
    pub cipher: Cipher,
    pub keymat: [u8; KEYMAT_MAX],
    /// Octets of one direction.
    half: usize,
    /// True if we sent the request that made it (RFC 7296, section 2.17).
    initiator: bool,
}

impl ChildSa {
    /// KEYMAT of one SA, split by direction (RFC 7296, section 2.17).
    /// `spis` are the SPI we put in packets we send, and ours to receive.
    fn derive(
        sa: &IkeSa,
        shared: Option<&[u8]>,
        nonces: (&[u8], &[u8]),
        spis: ([u8; 4], [u8; 4]),
        cipher: Cipher,
        initiator: bool,
    ) -> Result<Self, Error> {
        let lens = SkAlg::from_ids(cipher.encr, cipher.key_bits, cipher.integ)?.key_lens();
        let mut keymat = [0u8; KEYMAT_MAX];
        let seed = ChildSeed {
            shared,
            ni: nonces.0,
            nr: nonces.1,
        };
        ChildKeys::derive(sa.suite.prf, sa.sk_d(), seed, lens, &mut keymat)?;
        Ok(ChildSa {
            spi_out: spis.0,
            spi_in: spis.1,
            cipher,
            keymat,
            half: ChildKeys::size(lens) / 2,
            initiator,
        })
    }

    /// The SPI of packets we send (RFC 4303, section 2.1).
    pub fn spi_out(&self) -> &[u8; 4] {
        &self.spi_out
    }

    /// The SPI of packets we receive.
    pub fn spi_in(&self) -> &[u8; 4] {
        &self.spi_in
    }

    /// Algorithms for `esp::Builtin::new`.
    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// Keys of packets we send: encryption key, then integrity key
    /// (RFC 7296, section 2.17).
    pub fn keymat_out(&self) -> &[u8] {
        let (first, second) = self.keymat[..2 * self.half].split_at(self.half);
        if self.initiator {
            first
        } else {
            second
        }
    }

    /// Keys of packets we receive.
    pub fn keymat_in(&self) -> &[u8] {
        let (first, second) = self.keymat[..2 * self.half].split_at(self.half);
        if self.initiator {
            second
        } else {
            first
        }
    }

    /// Writes the SPI of the SA that stops being used into a Delete: the
    /// sender lists its inbound SPI (RFC 7296, section 1.4.1).
    pub fn delete_spi(&self) -> [u8; 4] {
        self.spi_in
    }

    /// Overwrites the keys with zeros.
    pub fn wipe(&mut self) {
        self.keymat.fill(0);
    }

    /// Maps the chosen transforms (RFC 7296, section 3.3.6).
    pub(crate) fn cipher_of(
        encr: u16,
        key_bits: Option<u16>,
        integ: Option<u16>,
    ) -> Result<Cipher, Error> {
        Ok(Cipher {
            encr,
            key_bits: key_bits.ok_or(Error::Unsupported)?,
            integ: integ.unwrap_or(0),
        })
    }

    /// Keys of the first Child SA, made by IKE_AUTH from the IKE_SA_INIT
    /// nonces (RFC 7296, section 2.17).
    pub(crate) fn first(
        sa: &IkeSa,
        nonces: (&[u8], &[u8]),
        spis: ([u8; 4], [u8; 4]),
        cipher: Cipher,
    ) -> Result<Self, Error> {
        Self::derive(sa, None, nonces, spis, cipher, true)
    }
}

/// The selector we ask for and accept: everything (RFC 7296, section 2.9).
pub(crate) const ANY: wire_ts::Selector = wire_ts::Selector::ipv4([0; 4], [255; 4]);

/// Our rekey of a Child SA, RFC 7296, sections 1.3.3 and 2.8: the request
/// and its response. The values here are needed again for the response.
pub struct ChildRekey {
    old_spi: [u8; 4],
    spi_in: [u8; 4],
    ni: [u8; NONCE_LEN],
    private: [u8; PRIVATE_MAX],
    /// DH group of the KE, `None` for a rekey without PFS.
    group: Option<DhGroup>,
    group_id: u16,
    message_id: u32,
}

impl ChildRekey {
    /// Draws our SPI, nonce and private value. `old_spi_in` is our inbound
    /// SPI of the SA being replaced; `pfs_group` is the DH group id (14, 15
    /// or 19) or `None` to rekey without a new exchange
    /// (RFC 7296, sections 1.3.3 and 2.17).
    pub fn new(
        old_spi_in: [u8; 4],
        pfs_group: Option<u16>,
        rng: &mut dyn Random,
    ) -> Result<Self, Error> {
        let group = pfs_group.map(DhGroup::from_id).transpose()?;
        let mut me = ChildRekey {
            old_spi: old_spi_in,
            spi_in: [0; 4],
            ni: [0; NONCE_LEN],
            private: [0; PRIVATE_MAX],
            group,
            group_id: pfs_group.unwrap_or(0),
            message_id: 0,
        };
        fresh_spi(&mut me.spi_in, rng);
        rng.fill(&mut me.ni);
        rng.fill(&mut me.private);
        Ok(me)
    }

    /// Message ID of the request, set by `request`.
    pub fn message_id(&self) -> u32 {
        self.message_id
    }

    /// Our new inbound SPI.
    pub fn spi_in(&self) -> &[u8; 4] {
        &self.spi_in
    }

    /// Writes the request into `out` and returns its size: REKEY_SA, SA,
    /// Ni, KE if there is PFS, TSi and TSr (RFC 7296, sections 1.3.3 and
    /// 2.8.2).
    pub fn request(
        &mut self,
        sa: &mut IkeSa,
        rng: &mut dyn Random,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.message_id = sa.window.next_request();
        let kind = Kind {
            exchange: CREATE_CHILD_SA,
            response: false,
            message_id: self.message_id,
        };
        let mut public = [0u8; DH_MAX];
        let public_len = match self.group {
            Some(g) => g.public(&self.private[..g.private_len()], &mut public)?,
            None => 0,
        };
        let mut ts_body = [0u8; 20];
        let ts_len = wire_ts::write(&[ANY], &mut ts_body)?;
        protect::seal(sa, kind, rng, out, |chain| {
            emit::notify_spi(
                chain,
                wire_sa::PROTOCOL_ESP,
                &self.old_spi,
                notify::REKEY_SA,
                &[],
            )?;
            emit::sa(chain, &offers::esp(&self.spi_in, self.group.is_some()))?;
            emit::nonce(chain, &self.ni)?;
            if self.group.is_some() {
                emit::ke(chain, self.group_id, &public[..public_len])?;
            }
            chain.append(wire_ts::PAYLOAD_I, &ts_body[..ts_len])?;
            chain.append(wire_ts::PAYLOAD_R, &ts_body[..ts_len])?;
            Ok(())
        })
    }

    /// Reads the response and derives the new SA (RFC 7296, sections 1.3.3
    /// and 2.17). A refusal is `Peer`: NO_PROPOSAL_CHOSEN asks the caller to
    /// retry with PFS, `InvalidKe` names the group to use, NO_ADDITIONAL_SAS
    /// means a collision (section 2.8.1).
    pub fn response(&self, sa: &mut IkeSa, msg: &mut [u8]) -> Result<ChildSa, Error> {
        self.response_with_nonces(sa, msg).map(|(child, _)| child)
    }

    /// Reads the response and also returns both nonces for collision handling.
    pub fn response_with_nonces(
        &self,
        sa: &mut IkeSa,
        msg: &mut [u8],
    ) -> Result<(ChildSa, RekeyNonces), Error> {
        let opened = protect::open(sa, msg)?;
        if !opened.is_response()
            || opened.header.exchange_type != CREATE_CHILD_SA
            || opened.header.message_id != self.message_id
            || !sa.window.awaits(self.message_id)
        {
            return Err(Error::BadHeader);
        }
        sa.window.acked(self.message_id);
        emit::peer_error(opened.payloads())?;

        let (mut chosen, mut key, mut nr, mut tsi, mut tsr) = (None, None, None, None, None);
        for payload in opened.payloads().flatten() {
            match payload.kind {
                wire_sa::PAYLOAD if chosen.is_none() => {
                    chosen = Some(select::response(
                        payload.data,
                        wire_sa::PROTOCOL_ESP,
                        4,
                        &offers::esp(&self.spi_in, self.group.is_some()),
                    )?);
                }
                ike_wire::ke::PAYLOAD if key.is_none() => key = Some(Ke::parse(payload.data)?),
                nonce::PAYLOAD if nr.is_none() => nr = Some(nonce::parse(payload.data)?),
                wire_ts::PAYLOAD_I => tsi = Some(payload.data),
                wire_ts::PAYLOAD_R => tsr = Some(payload.data),
                _ => {}
            }
        }
        let (Some(chosen), Some(nr), Some(tsi), Some(tsr)) = (chosen, nr, tsi, tsr) else {
            return Err(Error::Incomplete);
        };
        let nonces = RekeyNonces::new(&self.ni, nr)?;
        ts::narrowed(&[ANY], tsi)?;
        ts::narrowed(&[ANY], tsr)?;
        // The chosen group is the one of our KE (RFC 7296, section 1.2).
        if chosen.dh != self.group.map(|_| self.group_id) {
            return Err(Error::NotOffered);
        }
        let spi_out: [u8; 4] = chosen.spi.try_into().map_err(|_| Error::SpiLength)?;
        let mut shared = [0u8; DH_MAX];
        let mut shared_len = 0;
        if let Some(g) = self.group {
            let key = key.ok_or(Error::Incomplete)?;
            if key.group != self.group_id {
                return Err(Error::NotOffered);
            }
            shared_len = g.shared(&self.private[..g.private_len()], key.data, &mut shared)?;
        }
        let cipher = ChildSa::cipher_of(chosen.encr, chosen.key_bits, chosen.integ)?;
        let child = ChildSa::derive(
            sa,
            self.group.map(|_| &shared[..shared_len]),
            (&self.ni, nr),
            (spi_out, self.spi_in),
            cipher,
            true,
        )?;
        shared.fill(0);
        Ok((child, nonces))
    }
}

/// A Child SA made by a request of the peer, and the SA it replaces.
pub struct Rekeyed {
    pub child: ChildSa,
    /// The SPI of REKEY_SA: the inbound SPI of the sender, so our outbound
    /// SPI of the old SA (RFC 7296, section 1.3.3).
    pub replaced: [u8; 4],
}

/// Answers a CREATE_CHILD_SA request that rekeys a Child SA (RFC 7296,
/// sections 1.3.3 and 2.8). `request` was opened with `protect::open`.
///
/// Writes a response into `out`: the new SA, or a refusal made of
/// NO_PROPOSAL_CHOSEN, INVALID_KE_PAYLOAD with the group we take, or
/// NO_ADDITIONAL_SAS for a request that does not rekey (RFC 7296,
/// sections 1.3 and 3.10.1). A retransmission (`Request::Retransmission`) is
/// not answered here: the caller resends its cached response.
/// Collisions (section 2.8.1) are decided by the caller before this call.
pub fn respond_with_nonces(
    sa: &mut IkeSa,
    request: &Opened,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<Answer<(Rekeyed, RekeyNonces)>, Error> {
    let id = request.header.message_id;
    if request.is_response()
        || request.header.exchange_type != CREATE_CHILD_SA
        || sa.window.request(id) == Request::Retransmission
    {
        return Err(Error::BadHeader);
    }
    let (mut sa_body, mut key, mut ni, mut tsi, mut tsr, mut replaced) =
        (None, None, None, None, None, None);
    for payload in request.payloads().flatten() {
        match payload.kind {
            wire_sa::PAYLOAD if sa_body.is_none() => sa_body = Some(payload.data),
            ike_wire::ke::PAYLOAD if key.is_none() => key = Some(Ke::parse(payload.data)?),
            nonce::PAYLOAD if ni.is_none() => ni = Some(nonce::parse(payload.data)?),
            wire_ts::PAYLOAD_I => tsi = Some(payload.data),
            wire_ts::PAYLOAD_R => tsr = Some(payload.data),
            notify::PAYLOAD => {
                let n = Notify::parse(payload.data)?;
                if n.kind == notify::REKEY_SA && n.protocol == wire_sa::PROTOCOL_ESP {
                    replaced = <[u8; 4]>::try_from(n.spi).ok();
                }
            }
            _ => {}
        }
    }
    let reply = |rng: &mut dyn Random, out: &mut [u8], kind: u16, data: &[u8]| {
        protect::error_response(sa, CREATE_CHILD_SA, id, (kind, data), rng, out)
            .map(Answer::rejected)
    };
    let (Some(sa_body), Some(ni), Some(tsi), Some(tsr)) = (sa_body, ni, tsi, tsr) else {
        return Err(Error::Incomplete);
    };
    // A request that creates a new SA instead of rekeying is not served: the
    // tunnel has exactly one Child SA (RFC 7296, section 1.3.1).
    let Some(replaced) = replaced else {
        return reply(rng, out, notify::NO_ADDITIONAL_SAS, &[]);
    };
    let choice = match accept::request(sa_body, wire_sa::PROTOCOL_ESP, 4, key.map(|k| k.group)) {
        Ok(c) => c,
        Err(Error::NotOffered) => return reply(rng, out, notify::NO_PROPOSAL_CHOSEN, &[]),
        Err(e) => return Err(e),
    };
    ts::narrowed(&[ANY], tsi)?;
    ts::narrowed(&[ANY], tsr)?;

    // With a DH transform the KE must be of that group (RFC 7296, section 1.2).
    let dh = choice.dh.map(DhGroup::from_id).transpose()?;
    let mut shared = [0u8; DH_MAX];
    let mut public = [0u8; DH_MAX];
    let mut private = [0u8; PRIVATE_MAX];
    let (mut shared_len, mut public_len) = (0, 0);
    if let (Some(g), Some(group_id)) = (dh, choice.dh) {
        let Some(key) = key else {
            return Err(Error::Incomplete);
        };
        if key.group != group_id {
            return reply(
                rng,
                out,
                notify::INVALID_KE_PAYLOAD,
                &group_id.to_be_bytes(),
            );
        }
        rng.fill(&mut private[..g.private_len()]);
        public_len = g.public(&private[..g.private_len()], &mut public)?;
        shared_len = g.shared(&private[..g.private_len()], key.data, &mut shared)?;
    }

    let mut spi_in = [0u8; 4];
    fresh_spi(&mut spi_in, rng);
    let mut nr = [0u8; NONCE_LEN];
    rng.fill(&mut nr);
    let nonces = RekeyNonces::new(ni, &nr)?;
    let spi_out: [u8; 4] = choice.spi.try_into().map_err(|_| Error::SpiLength)?;
    let cipher = ChildSa::cipher_of(choice.encr, Some(choice.key_bits), choice.integ)?;
    let child = ChildSa::derive(
        sa,
        dh.map(|_| &shared[..shared_len]),
        (ni, &nr),
        (spi_out, spi_in),
        cipher,
        false,
    )?;

    let mut transforms = [Transform::new(0, 0, None); 5];
    let count = choice.transforms(&mut transforms);
    let offer = Offer {
        num: choice.num,
        protocol: wire_sa::PROTOCOL_ESP,
        spi: &spi_in,
        transforms: &transforms[..count],
    };
    let kind = Kind {
        exchange: CREATE_CHILD_SA,
        response: true,
        message_id: id,
    };
    let len = protect::seal(sa, kind, rng, out, |chain| {
        emit::sa(chain, &[offer])?;
        emit::nonce(chain, &nr)?;
        if let Some(group_id) = choice.dh {
            emit::ke(chain, group_id, &public[..public_len])?;
        }
        // Everything we were asked for is accepted as it is: a subset of
        // "any", so also a legal narrowing (RFC 7296, section 2.9).
        chain.append(wire_ts::PAYLOAD_I, tsi)?;
        chain.append(wire_ts::PAYLOAD_R, tsr)?;
        Ok(())
    })?;
    shared.fill(0);
    private.fill(0);
    Ok(Answer {
        len,
        created: Some((Rekeyed { child, replaced }, nonces)),
    })
}

/// Backwards-compatible responder API when collision nonce data is not needed.
pub fn respond(
    sa: &mut IkeSa,
    request: &Opened,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<Answer<Rekeyed>, Error> {
    let answer = respond_with_nonces(sa, request, rng, out)?;
    Ok(Answer {
        len: answer.len,
        created: answer.created.map(|(rekeyed, _)| rekeyed),
    })
}

/// A non-zero SPI of a Child SA (RFC 4303, section 2.1).
fn fresh_spi(spi: &mut [u8; 4], rng: &mut dyn Random) {
    while *spi == [0; 4] {
        rng.fill(spi);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sa::Suite;
    use crate::select::Chosen;

    struct ZeroRng {
        calls: usize,
    }

    impl Random for ZeroRng {
        fn fill(&mut self, out: &mut [u8]) {
            self.calls += 1;
            if self.calls == 1 {
                out.fill(0);
            } else {
                out.fill(0xAA);
            }
        }
    }

    fn create_test_ike_sa() -> IkeSa {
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
        let suite = Suite::from_chosen(&chosen).unwrap();
        let shared = [0x55u8; 32];
        let nonces = ([0x11u8; 32].as_slice(), [0x22u8; 32].as_slice());
        let spis = ([0x01u8; 8], [0x02u8; 8]);
        IkeSa::initial(suite, &shared, nonces, spis).unwrap()
    }

    // RFC 7296, Section 2.17: Maximum KEYMAT length constant for ESP SA pair.
    // KEYMAT_MAX constant MUST equal 136 bytes (2 * (36 + 32)).
    #[test]
    fn rfc7296_section_2_17_keymat_max_constant() {
        assert_eq!(KEYMAT_MAX, 136);
        assert_eq!(KEYMAT_MAX, 2 * (36 + 32));
    }

    // RFC 3526, Section 4: Longest public value size for supported MODP DH groups.
    // DH_MAX constant MUST equal 384 bytes (group 15 MODP 3072-bit).
    #[test]
    fn rfc3526_section_4_dh_max_constant() {
        assert_eq!(DH_MAX, 384);
    }

    // RFC 3526, Section 8: Maximum private Diffie-Hellman exponent length.
    // PRIVATE_MAX constant MUST equal 40 bytes (320 bits).
    #[test]
    fn rfc3526_section_8_private_max_constant() {
        assert_eq!(PRIVATE_MAX, 40);
    }

    // RFC 7296, Section 3.9: Nonce payload length requirement.
    // NONCE_LEN constant MUST equal 32 bytes.
    #[test]
    fn rfc7296_section_3_9_nonce_len_constant() {
        assert_eq!(NONCE_LEN, 32);
    }

    // RFC 7296, Section 2.9: Wildcard Traffic Selector for IPv4.
    // ANY selector MUST match all IPv4 addresses from 0.0.0.0 to 255.255.255.255.
    #[test]
    fn rfc7296_section_2_9_any_traffic_selector_constant() {
        let expected = wire_ts::Selector::ipv4([0, 0, 0, 0], [255, 255, 255, 255]);
        assert_eq!(ANY, expected);
    }

    // RFC 4303, Section 2.1: Non-zero Security Parameter Index (SPI) generation.
    // fresh_spi MUST retry if RNG produces zero SPI [0,0,0,0] and output non-zero SPI.
    #[test]
    fn rfc4303_section_2_1_fresh_spi_retries_on_zero_spi() {
        let mut rng = ZeroRng { calls: 0 };
        let mut spi = [0u8; 4];
        fresh_spi(&mut spi, &mut rng);
        assert_ne!(spi, [0u8; 4]);
        assert_eq!(spi, [0xAA; 4]);
        assert_eq!(rng.calls, 2);
    }

    // RFC 7296, Section 3.3.6: Cipher construction from proposal transforms.
    // cipher_of maps encryption ID, key length, and integrity algorithm; returns Error::Unsupported if key_bits missing.
    #[test]
    fn rfc7296_section_3_3_6_cipher_of_valid_and_missing_key_bits() {
        // Positive: Valid cipher configuration
        let c = ChildSa::cipher_of(12, Some(128), Some(12)).expect("valid cipher created");
        assert_eq!(c.encr, 12);
        assert_eq!(c.key_bits, 128);
        assert_eq!(c.integ, 12);

        // Positive: AEAD cipher with integ = None defaults to 0
        let aead = ChildSa::cipher_of(20, Some(256), None).expect("AEAD cipher created");
        assert_eq!(aead.integ, 0);

        // Negative: Missing key_bits returns Error::Unsupported
        let err = ChildSa::cipher_of(12, None, Some(12));
        assert_eq!(err.err(), Some(Error::Unsupported));
    }

    // RFC 7296, Section 2.17: Directional Keying Material derivation.
    // derive() splits derived keys between initiator and responder outbound keymats correctly.
    #[test]
    fn rfc7296_section_2_17_child_sa_derive_directional_key_mat() {
        let sa = create_test_ike_sa();
        let cipher = Cipher { encr: 12, key_bits: 128, integ: 12 };
        let nonces = ([0x10u8; 32].as_slice(), [0x20u8; 32].as_slice());
        let spis = ([0x01, 0x02, 0x03, 0x04], [0x05, 0x06, 0x07, 0x08]);

        let child_init = ChildSa::derive(&sa, None, nonces, spis, cipher, true).unwrap();
        let child_resp = ChildSa::derive(&sa, None, nonces, spis, cipher, false).unwrap();

        assert_eq!(child_init.spi_out(), &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(child_init.spi_in(), &[0x05, 0x06, 0x07, 0x08]);

        // Initiator outbound keymat matches responder inbound keymat
        assert_eq!(child_init.keymat_out(), child_resp.keymat_in());
        assert_eq!(child_init.keymat_in(), child_resp.keymat_out());
        assert_ne!(child_init.keymat_out(), child_init.keymat_in());
    }

    // RFC 7296, Section 2.17: First Child SA creation during IKE_AUTH.
    // ChildSa::first derives initial Child SA keys using IKE_SA_INIT nonces without DH shared secret.
    #[test]
    fn rfc7296_section_2_17_child_sa_first_derivation() {
        let sa = create_test_ike_sa();
        let cipher = Cipher { encr: 12, key_bits: 128, integ: 12 };
        let nonces = ([0x11u8; 32].as_slice(), [0x22u8; 32].as_slice());
        let spis = ([0x01, 0x02, 0x03, 0x04], [0x05, 0x06, 0x07, 0x08]);

        let child = ChildSa::first(&sa, nonces, spis, cipher).expect("first child sa derived");
        assert_eq!(child.spi_out(), &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(child.spi_in(), &[0x05, 0x06, 0x07, 0x08]);
        assert_eq!(child.cipher(), cipher);
        assert!(!child.keymat_out().is_empty());
    }

    // RFC 7296, Section 2.17: Overwriting Child SA key material on teardown.
    // ChildSa::wipe zeroes out keymat buffer completely.
    #[test]
    fn rfc7296_section_2_17_child_sa_wipe_clears_keys() {
        let sa = create_test_ike_sa();
        let cipher = Cipher { encr: 12, key_bits: 128, integ: 12 };
        let nonces = ([0x33u8; 32].as_slice(), [0x44u8; 32].as_slice());
        let spis = ([0x01, 0x02, 0x03, 0x04], [0x05, 0x06, 0x07, 0x08]);

        let mut child = ChildSa::first(&sa, nonces, spis, cipher).unwrap();
        assert!(child.keymat_out().iter().any(|&b| b != 0));

        child.wipe();
        assert!(child.keymat_out().iter().all(|&b| b == 0));
        assert!(child.keymat_in().iter().all(|&b| b == 0));
    }

    // RFC 7296, Section 1.4.1 & RFC 4303, Section 2.1: Delete payload SPI listing.
    // delete_spi returns inbound SPI for inclusion in Delete payload.
    #[test]
    fn rfc7296_section_1_4_1_child_sa_delete_spi_returns_inbound_spi() {
        let sa = create_test_ike_sa();
        let cipher = Cipher { encr: 12, key_bits: 128, integ: 12 };
        let nonces = ([0x55u8; 32].as_slice(), [0x66u8; 32].as_slice());
        let spis = ([0xaa, 0xbb, 0xcc, 0xdd], [0x11, 0x22, 0x33, 0x44]);

        let child = ChildSa::first(&sa, nonces, spis, cipher).unwrap();
        assert_eq!(child.delete_spi(), [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(child.delete_spi(), *child.spi_in());
    }
}
