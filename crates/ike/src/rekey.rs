//! Rekey of the IKE SA with CREATE_CHILD_SA, RFC 7296, sections 1.3.2, 2.8
//! and 2.18, as the initiator and as the responder. The new SA is a fresh
//! `IkeSa`; the Child SAs go on unchanged (section 2.18). After the swap the
//! old SA is closed with `info::request` and `Items::delete_ike`, sent over
//! the old SA (section 1.3.2).

use ike_crypto::DhGroup;
use ike_wire::sa::{self as wire_sa, Offer, Transform};
use ike_wire::{ke::Ke, nonce};

use crate::accept;
use crate::emit;
use crate::offers;
use crate::protect::{self, Answer, Kind, Opened, CREATE_CHILD_SA};
use crate::random::Random;
use crate::sa::{IkeSa, Suite};
use crate::select;
use crate::window::Request;
use crate::Error;

use ike_wire::notify;

/// Octets of our nonce (RFC 7296, section 3.9).
const NONCE_LEN: usize = 32;
/// Largest nonce accepted by the IKEv2 wire format (RFC 7296, section 3.9).
const NONCE_MAX: usize = 256;

/// Nonces of one CREATE_CHILD_SA rekey exchange (RFC 7296, section 2.8.1).
/// The value is owned so both peers' exchanges can be compared after either
/// response arrives. No allocation is needed in the `no_std` core.
#[derive(Clone, Copy)]
pub struct RekeyNonces {
    ni: [u8; NONCE_MAX],
    ni_len: usize,
    nr: [u8; NONCE_MAX],
    nr_len: usize,
}

impl RekeyNonces {
    /// Copies a valid initiator/responder nonce pair.
    pub fn new(ni: &[u8], nr: &[u8]) -> Result<Self, Error> {
        let ni = nonce::parse(ni)?;
        let nr = nonce::parse(nr)?;
        let mut value = Self {
            ni: [0; NONCE_MAX],
            ni_len: ni.len(),
            nr: [0; NONCE_MAX],
            nr_len: nr.len(),
        };
        value.ni[..ni.len()].copy_from_slice(ni);
        value.nr[..nr.len()].copy_from_slice(nr);
        Ok(value)
    }

    /// Initiator nonce (Ni).
    pub fn initiator(&self) -> &[u8] { &self.ni[..self.ni_len] }

    /// Responder nonce (Nr).
    pub fn responder(&self) -> &[u8] { &self.nr[..self.nr_len] }

    /// Pair in the order expected by [`keeps_ours`].
    pub fn pair(&self) -> (&[u8], &[u8]) { (self.initiator(), self.responder()) }
}

/// Longest public value or shared secret (RFC 3526, section 4).
const DH_MAX: usize = 384;
/// Octets of a private DH value, at most (RFC 3526, section 8).
const PRIVATE_MAX: usize = 40;

/// Our rekey of the IKE SA: values for the response (RFC 7296, section 2.18).
pub struct IkeRekey {
    spi_i: [u8; 8],
    ni: [u8; NONCE_LEN],
    private: [u8; PRIVATE_MAX],
    message_id: u32,
}

impl IkeRekey {
    /// Draws the new SPI, nonce and private DH value
    /// (RFC 7296, sections 2.6, 2.10 and 2.12). The group is 14, as in
    /// IKE_SA_INIT; a DH exchange is always done (section 2.18).
    pub fn new(rng: &mut dyn Random) -> Self {
        let mut me = IkeRekey {
            spi_i: [0; 8],
            ni: [0; NONCE_LEN],
            private: [0; PRIVATE_MAX],
            message_id: 0,
        };
        while me.spi_i == [0; 8] {
            rng.fill(&mut me.spi_i);
        }
        rng.fill(&mut me.ni);
        rng.fill(&mut me.private);
        me
    }

    /// Message ID of the request, set by `request`.
    pub fn message_id(&self) -> u32 {
        self.message_id
    }

    /// Writes the request into `out` and returns its size: SA with the new
    /// SPI, Ni and KE (RFC 7296, section 1.3.2).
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
        let n = DhGroup::Modp2048.public(&self.private, &mut public)?;
        protect::seal(sa, kind, rng, out, |chain| {
            emit::sa(chain, &offers::ike(&self.spi_i))?;
            emit::nonce(chain, &self.ni)?;
            emit::ke(chain, wire_sa::DH_MODP_2048, &public[..n])
        })
    }

    /// Reads the response and returns the new IKE SA: we are its initiator
    /// (RFC 7296, section 2.18). NO_ADDITIONAL_SAS is `Peer`: the peer
    /// refused or a collision happened (section 2.8.1).
    pub fn response(&self, sa: &mut IkeSa, msg: &mut [u8]) -> Result<IkeSa, Error> {
        self.response_with_nonces(sa, msg).map(|(new_sa, _)| new_sa)
    }

    /// Reads the response and also returns the Ni/Nr pair needed to resolve
    /// a simultaneous rekey (RFC 7296, section 2.8.1).
    pub fn response_with_nonces(
        &self,
        sa: &mut IkeSa,
        msg: &mut [u8],
    ) -> Result<(IkeSa, RekeyNonces), Error> {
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

        let (mut chosen, mut key, mut nr) = (None, None, None);
        for payload in opened.payloads().flatten() {
            match payload.kind {
                wire_sa::PAYLOAD if chosen.is_none() => {
                    chosen = Some(select::response(
                        payload.data,
                        wire_sa::PROTOCOL_IKE,
                        8,
                        &offers::ike(&self.spi_i),
                    )?);
                }
                ike_wire::ke::PAYLOAD if key.is_none() => key = Some(Ke::parse(payload.data)?),
                nonce::PAYLOAD if nr.is_none() => nr = Some(nonce::parse(payload.data)?),
                _ => {}
            }
        }
        let (Some(chosen), Some(key), Some(nr)) = (chosen, key, nr) else {
            return Err(Error::Incomplete);
        };
        let nonces = RekeyNonces::new(&self.ni, nr)?;
        if chosen.dh != Some(wire_sa::DH_MODP_2048)
            || key.group != wire_sa::DH_MODP_2048
            || key.data.len() != DhGroup::Modp2048.public_len()
        {
            return Err(Error::NotOffered);
        }
        let spi_r: [u8; 8] = chosen.spi.try_into().map_err(|_| Error::SpiLength)?;
        let suite = Suite::from_chosen(&chosen)?;
        let mut shared = [0u8; DH_MAX];
        let n = DhGroup::Modp2048.shared(&self.private, key.data, &mut shared)?;
        let new = IkeSa::rekeyed(
            sa,
            suite,
            &shared[..n],
            (&self.ni, nr),
            (self.spi_i, spi_r),
            true,
        )?;
        shared.fill(0);
        Ok((new, nonces))
    }
}

/// Answers a CREATE_CHILD_SA request that rekeys the IKE SA (RFC 7296,
/// sections 1.3.2 and 2.18). `request` was opened with `protect::open`.
///
/// The response goes into `out`. It is protected with the old keys, as the
/// request was; the caller then uses the new `IkeSa` for everything after it
/// (section 2.18). `created` is `None` for a refusal: NO_PROPOSAL_CHOSEN or
/// INVALID_KE_PAYLOAD with the group we take (section 3.10.1). A
/// retransmission is `BadHeader`: the caller resends its cached response.
/// Collisions (section 2.8.1) are decided by the caller before this call.
pub fn respond_with_nonces(
    sa: &mut IkeSa,
    request: &Opened,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<Answer<(IkeSa, RekeyNonces)>, Error> {
    let id = request.header.message_id;
    if request.is_response()
        || request.header.exchange_type != CREATE_CHILD_SA
        || sa.window.request(id) == Request::Retransmission
    {
        return Err(Error::BadHeader);
    }
    let (mut sa_body, mut key, mut ni) = (None, None, None);
    for payload in request.payloads().flatten() {
        match payload.kind {
            wire_sa::PAYLOAD if sa_body.is_none() => sa_body = Some(payload.data),
            ike_wire::ke::PAYLOAD if key.is_none() => key = Some(Ke::parse(payload.data)?),
            nonce::PAYLOAD if ni.is_none() => ni = Some(nonce::parse(payload.data)?),
            _ => {}
        }
    }
    let (Some(sa_body), Some(key), Some(ni)) = (sa_body, key, ni) else {
        return Err(Error::Incomplete);
    };
    let reject = |rng: &mut dyn Random, out: &mut [u8], kind: u16, data: &[u8]| {
        protect::error_response(sa, CREATE_CHILD_SA, id, (kind, data), rng, out)
            .map(Answer::rejected)
    };
    let choice = match accept::request(sa_body, wire_sa::PROTOCOL_IKE, 8, Some(key.group)) {
        Ok(c) => c,
        Err(Error::NotOffered) => return reject(rng, out, notify::NO_PROPOSAL_CHOSEN, &[]),
        Err(e) => return Err(e),
    };
    let Some(group_id) = choice.dh else {
        return Err(Error::Incomplete);
    };
    if key.group != group_id {
        return reject(
            rng,
            out,
            notify::INVALID_KE_PAYLOAD,
            &group_id.to_be_bytes(),
        );
    }
    let group = DhGroup::from_id(group_id)?;
    if key.data.len() != group.public_len() {
        return Err(Error::Crypto(ike_crypto::Error::PublicValue));
    }
    let suite = Suite::from_chosen(&crate::select::Chosen {
        num: choice.num,
        spi: choice.spi,
        encr: choice.encr,
        key_bits: Some(choice.key_bits),
        integ: choice.integ,
        prf: choice.prf,
        dh: choice.dh,
        esn: None,
    })?;

    let mut private = [0u8; PRIVATE_MAX];
    rng.fill(&mut private[..group.private_len()]);
    let mut public = [0u8; DH_MAX];
    let public_len = group.public(&private[..group.private_len()], &mut public)?;
    let mut shared = [0u8; DH_MAX];
    let shared_len = group.shared(&private[..group.private_len()], key.data, &mut shared)?;
    let mut nr = [0u8; NONCE_LEN];
    rng.fill(&mut nr);
    let mut spi_r = [0u8; 8];
    while spi_r == [0; 8] {
        rng.fill(&mut spi_r);
    }
    let spi_i: [u8; 8] = choice.spi.try_into().map_err(|_| Error::SpiLength)?;
    let nonces = RekeyNonces::new(ni, &nr)?;
    let new = IkeSa::rekeyed(
        sa,
        suite,
        &shared[..shared_len],
        (ni, &nr),
        (spi_i, spi_r),
        false,
    )?;

    let mut transforms = [Transform::new(0, 0, None); 5];
    let count = choice.transforms(&mut transforms);
    let offer = Offer {
        num: choice.num,
        protocol: wire_sa::PROTOCOL_IKE,
        spi: &spi_r,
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
        emit::ke(chain, group_id, &public[..public_len])
    })?;
    private.fill(0);
    shared.fill(0);
    Ok(Answer {
        len,
        created: Some((new, nonces)),
    })
}

/// Backwards-compatible responder API when collision nonce data is not needed.
pub fn respond(
    sa: &mut IkeSa,
    request: &Opened,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<Answer<IkeSa>, Error> {
    let answer = respond_with_nonces(sa, request, rng, out)?;
    Ok(Answer {
        len: answer.len,
        created: answer.created.map(|(new_sa, _)| new_sa),
    })
}

/// Decides a rekey collision (RFC 7296, section 2.8.1): each side compares
/// the lowest of the four nonces of the two exchanges, and the exchange
/// that holds it keeps its new SA; the other side deletes its own new SA.
/// `ours` and `theirs` are `(Ni, Nr)` of each exchange. True: our new SA
/// stays.
pub fn keeps_ours(ours: (&[u8], &[u8]), theirs: (&[u8], &[u8])) -> bool {
    // Nonces of one length compare as big endian numbers; a shorter one is
    // smaller, as numbers (RFC 7296, section 2.8.1).
    fn lower<'a>(a: &'a [u8], b: &'a [u8]) -> &'a [u8] {
        if (a.len(), a) <= (b.len(), b) {
            a
        } else {
            b
        }
    }
    let mine = lower(ours.0, ours.1);
    let other = lower(theirs.0, theirs.1);
    (mine.len(), mine) <= (other.len(), other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Random;

    struct TestRng {
        counter: u8,
    }

    impl TestRng {
        fn new() -> Self {
            Self { counter: 1 }
        }
    }

    impl Random for TestRng {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out.iter_mut() {
                *b = self.counter;
                self.counter = self.counter.wrapping_add(1);
            }
        }
    }

    // RFC 7296, Section 3.9: Nonce length constant verification.
    // Nonce length MUST be 32 octets (between 16 and 256 octets).
    #[test]
    fn rfc7296_section_3_9_rekey_nonce_len_constant() {
        assert_eq!(NONCE_LEN, 32);
        assert!(NONCE_LEN >= 16 && NONCE_LEN <= 256);
    }

    // RFC 3526, Section 4: Maximum DH public value size constant.
    // Maximum DH size MUST be 384 octets (for 3072-bit MODP group).
    #[test]
    fn rfc3526_section_4_dh_max_constant() {
        assert_eq!(DH_MAX, 384);
    }

    // RFC 3526, Section 8: Private DH value length constant.
    // Private DH value length MUST be at most 40 octets.
    #[test]
    fn rfc3526_section_8_private_max_constant() {
        assert_eq!(PRIVATE_MAX, 40);
    }

    // RFC 7296, Section 2.6 & Section 2.10: IkeRekey internal fields initialization.
    // IkeRekey::new MUST generate non-zero SPI, nonce, private key, and set message_id to 0.
    #[test]
    fn rfc7296_section_2_6_rekey_struct_initialization_private_fields() {
        let mut rng = TestRng::new();
        let rekey = IkeRekey::new(&mut rng);
        assert_ne!(rekey.spi_i, [0u8; 8]);
        assert_ne!(rekey.ni, [0u8; NONCE_LEN]);
        assert_ne!(rekey.private, [0u8; PRIVATE_MAX]);
        assert_eq!(rekey.message_id(), 0);
    }

    // RFC 7296, Section 2.8.1: Collision resolution helper unit test.
    // keeps_ours correctly compares equal length nonces as big endian numbers
    // and considers shorter nonces smaller.
    #[test]
    fn rfc7296_section_2_8_1_keeps_ours_unit_test() {
        // Equal length nonces: lower number wins
        let ours_equal_win = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
        let theirs_equal_lose = ([1u8, 2, 4].as_slice(), [4u8, 5, 6].as_slice());
        assert!(keeps_ours(ours_equal_win, theirs_equal_lose));

        let ours_equal_lose = ([1u8, 2, 5].as_slice(), [4u8, 5, 6].as_slice());
        let theirs_equal_win = ([1u8, 2, 4].as_slice(), [4u8, 5, 6].as_slice());
        assert!(!keeps_ours(ours_equal_lose, theirs_equal_win));

        // Different length nonces: shorter length wins
        let ours_short = ([1u8, 2].as_slice(), [3u8, 4, 5].as_slice());
        let theirs_long = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
        assert!(keeps_ours(ours_short, theirs_long));

        let ours_long = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
        let theirs_short = ([1u8, 2].as_slice(), [3u8, 4, 5].as_slice());
        assert!(!keeps_ours(ours_long, theirs_short));
    }
}
