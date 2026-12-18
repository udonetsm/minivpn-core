//! IKE_AUTH of the initiator, RFC 7296, sections 1.2, 2.15 and 2.16: login
//! with a shared key, or with EAP after a certificate check, and the first
//! Child SA.
//!
//! The EAP method (`eap-mschapv2`) and the certificate check (`cert-auth`)
//! are run by the caller between the calls here; this module only moves
//! their bytes and computes AUTH. The order for a shared key:
//! `first_request`, `reply`, `finish`. For EAP: `first_request`, `reply`
//! (certificate check with `server_octets`), then `eap_request` and `reply`
//! as often as the server asks, `final_request`, `reply`, `finish`.

use ike_crypto::{Prf, PRF_MAX_LEN};
use ike_wire::auth::{self as wire_auth, Auth};
use ike_wire::cert::{self, Cert};
use ike_wire::eap::{self, Eap};
use ike_wire::{cp, id, notify, sa as wire_sa, ts as wire_ts};

use crate::child::{ChildSa, ANY};
use crate::config::{self, Lease};
use crate::emit;
use crate::identity::Identity;
use crate::init::NONCE_LEN;
use crate::offers;
use crate::protect::{self, Kind, Opened, IKE_AUTH};
use crate::random::Random;
use crate::sa::IkeSa;
use crate::select;
use crate::ts::{self, Cidr};
use crate::Error;

/// Longest nonce of the responder (RFC 7296, section 3.9).
const NR_MAX: usize = 256;
/// Longest ID payload body we keep for AUTH (RFC 7296, section 3.5).
pub const ID_MAX: usize = 512;
/// The text AUTH mixes into the shared secret (RFC 7296, section 2.15).
const KEY_PAD: &[u8] = b"Key Pad for IKEv2";

/// What the caller decides about the login.
#[derive(Debug, Clone, Copy)]
pub struct Login<'a> {
    /// Our identity, sent as IDi (RFC 7296, section 3.5).
    pub identity: Identity<'a>,
    /// The shared key. `None`: EAP, so the first request has no AUTH
    /// (RFC 7296, section 2.16).
    pub psk: Option<&'a [u8]>,
    /// Ask for MOBIKE (RFC 4555, section 3.1).
    pub mobike: bool,
}

/// The state between IKE_SA_INIT and the end of IKE_AUTH. Owned by the
/// caller; `into_sa` gives the IKE SA when it is over.
pub struct Handshake {
    sa: IkeSa,
    ni: [u8; NONCE_LEN],
    nr: [u8; NR_MAX],
    nr_len: usize,
    /// Our inbound SPI, offered in the first request.
    spi_in: [u8; 4],
    /// IDi as sent, with RESERVED: AUTH covers it (RFC 7296, section 2.15).
    my_id: [u8; ID_MAX],
    my_id_len: usize,
    /// IDr as received; the same.
    idr: [u8; ID_MAX],
    idr_len: usize,
    /// Message ID of the request we wait an answer for.
    last_id: u32,
}

/// What a finished IKE_AUTH made.
pub struct Established {
    pub lease: Lease,
    pub child: ChildSa,
    /// The server agreed to MOBIKE (RFC 4555, section 3.2).
    pub mobike: bool,
    /// Number of subnets written into the caller's `routes`.
    pub routes: usize,
}

impl Handshake {
    pub(crate) fn new(sa: IkeSa, ni: [u8; NONCE_LEN], nr: &[u8]) -> Result<Self, Error> {
        let mut me = Handshake {
            sa,
            ni,
            nr: [0; NR_MAX],
            nr_len: nr.len(),
            spi_in: [0; 4],
            my_id: [0; ID_MAX],
            my_id_len: 0,
            idr: [0; ID_MAX],
            idr_len: 0,
            last_id: 0,
        };
        me.nr
            .get_mut(..nr.len())
            .ok_or(Error::TooMany)?
            .copy_from_slice(nr);
        Ok(me)
    }

    /// The IKE SA, for DPD and the like while the login runs.
    pub fn sa(&self) -> &IkeSa {
        &self.sa
    }

    /// Our nonce of IKE_SA_INIT: one input of the server signature check
    /// (RFC 7296, section 2.15).
    pub fn nonce_i(&self) -> &[u8] {
        &self.ni
    }

    /// Peer's nonce of IKE_SA_INIT.
    pub fn nonce_r(&self) -> &[u8] {
        &self.nr[..self.nr_len]
    }

    /// Gives the IKE SA when the login is over.
    pub fn into_sa(self) -> IkeSa {
        self.sa
    }

    /// Writes the first IKE_AUTH request into `out` and returns its size:
    /// IDi, AUTH (shared key only), CP, MOBIKE_SUPPORTED, SA, TSi, TSr
    /// (RFC 7296, section 1.2). `real_message1` is our IKE_SA_INIT request.
    pub fn first_request(
        &mut self,
        login: &Login,
        real_message1: &[u8],
        rng: &mut dyn Random,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        while self.spi_in == [0; 4] {
            rng.fill(&mut self.spi_in);
        }
        self.my_id_len = login.identity.write(&mut self.my_id)?;
        let mut cp_body = [0u8; 16];
        let cp_len = config::request(&mut cp_body)?;
        let mut ts_body = [0u8; 20];
        let ts_len = wire_ts::write(&[ANY], &mut ts_body)?;
        let mut auth_body = [0u8; 4 + PRF_MAX_LEN];
        let auth_len = match login.psk {
            Some(psk) => Some(self.auth_body(psk, real_message1, &mut auth_body)?),
            None => None,
        };
        let kind = self.next_kind(false);
        protect::seal(&self.sa, kind, rng, out, |chain| {
            chain.append(id::PAYLOAD_I, &self.my_id[..self.my_id_len])?;
            if let Some(n) = auth_len {
                chain.append(wire_auth::PAYLOAD, &auth_body[..n])?;
            }
            chain.append(cp::PAYLOAD, &cp_body[..cp_len])?;
            if login.mobike {
                emit::notify(chain, notify::MOBIKE_SUPPORTED, &[])?;
            }
            emit::sa(chain, &offers::esp(&self.spi_in, false))?;
            chain.append(wire_ts::PAYLOAD_I, &ts_body[..ts_len])?;
            chain.append(wire_ts::PAYLOAD_R, &ts_body[..ts_len])?;
            Ok(())
        })
    }

    /// Writes a request with one EAP message, the answer to a request of the
    /// server (RFC 7296, section 2.16). `message` is an EAP message as
    /// `ike_wire::eap::Eap::write` makes it.
    pub fn eap_request(
        &mut self,
        message: &[u8],
        rng: &mut dyn Random,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // A body that does not parse as EAP is a bug of the caller.
        Eap::parse(message)?;
        let kind = self.next_kind(false);
        protect::seal(&self.sa, kind, rng, out, |chain| {
            Ok(chain.append(eap::PAYLOAD, message)?)
        })
    }

    /// Writes the last request of an EAP login: AUTH made from the `msk` of
    /// the EAP method (RFC 7296, section 2.16).
    pub fn final_request(
        &mut self,
        msk: &[u8],
        real_message1: &[u8],
        rng: &mut dyn Random,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut auth_body = [0u8; 4 + PRF_MAX_LEN];
        let n = self.auth_body(msk, real_message1, &mut auth_body)?;
        let kind = self.next_kind(false);
        protect::seal(&self.sa, kind, rng, out, |chain| {
            Ok(chain.append(wire_auth::PAYLOAD, &auth_body[..n])?)
        })
    }

    /// Opens a response to the last request (RFC 7296, section 2.2). Keeps
    /// IDr if it has one: AUTH covers it (section 2.15).
    ///
    /// An error notification is `Peer`: AUTHENTICATION_FAILED (24) after an
    /// EAP request means a wrong login or password.
    pub fn reply<'a>(&mut self, msg: &'a mut [u8]) -> Result<Reply<'a>, Error> {
        let opened = protect::open(&self.sa, msg)?;
        if !opened.is_response()
            || opened.header.exchange_type != IKE_AUTH
            || opened.header.message_id != self.last_id
            || !self.sa.window.awaits(self.last_id)
        {
            return Err(Error::BadHeader);
        }
        self.sa.window.acked(self.last_id);
        emit::peer_error(opened.payloads())?;
        let reply = Reply { opened };
        if let Some(body) = reply.find(id::PAYLOAD_R) {
            self.idr
                .get_mut(..body.len())
                .ok_or(Error::TooMany)?
                .copy_from_slice(body);
            self.idr_len = body.len();
        }
        Ok(reply)
    }

    /// `prf(SK_pr, IDr')`: the third part of the octets the server signs
    /// (RFC 7296, section 2.15), for `cert_auth::SignedOctets`. Needs a
    /// `reply` with IDr before. Returns the size.
    pub fn maced_idr(&self, out: &mut [u8; PRF_MAX_LEN]) -> Result<usize, Error> {
        if self.idr_len == 0 {
            return Err(Error::Incomplete);
        }
        let prf = self.sa.suite.prf;
        Ok(prf.evaluate(self.sa.sk_p(false), &[&self.idr[..self.idr_len]], out)?)
    }

    /// Checks the last response, the one with the server AUTH, and ends the
    /// login (RFC 7296, section 2.15). `secret` is the shared key, or the
    /// MSK of EAP; `real_message2` is the IKE_SA_INIT response. The
    /// subnets of the tunnel are written into `routes`.
    pub fn finish(
        &mut self,
        reply: &Reply,
        secret: &[u8],
        real_message2: &[u8],
        routes: &mut [Cidr],
    ) -> Result<Established, Error> {
        let auth = reply.auth()?.ok_or(Error::Incomplete)?;
        if auth.method != wire_auth::SHARED_KEY_MIC {
            return Err(Error::Unsupported);
        }
        self.finish_with_auth(reply, Some(secret), real_message2, routes, |_, _, _, _, _| false)
    }

    /// Completes IKE_AUTH after validating the responder AUTH payload.
    ///
    /// Shared-key AUTH is verified with `secret` (PSK or EAP MSK). For
    /// signature AUTH, `secret` is `None` and `verify_signature` receives
    /// the AUTH method/data and the three RFC 7296 signed octets. Certificate
    /// path building and public-key verification deliberately stay in the
    /// caller (`cert-auth`), keeping this core independent of PKI policy.
    pub fn finish_with_auth<F>(
        &mut self,
        reply: &Reply,
        secret: Option<&[u8]>,
        real_message2: &[u8],
        routes: &mut [Cidr],
        verify_signature: F,
    ) -> Result<Established, Error>
    where
        F: FnOnce(u8, &[u8], &[u8], &[u8], &[u8]) -> bool,
    {
        let (mut sa_body, mut cp_body, mut tsi, mut tsr) = (None, None, None, None);
        for payload in reply.opened.payloads().flatten() {
            match payload.kind {
                // The server wants EAP while we have a key (RFC 7296,
                // section 2.16).
                eap::PAYLOAD => return Err(Error::Unsupported),
                wire_sa::PAYLOAD if sa_body.is_none() => sa_body = Some(payload.data),
                cp::PAYLOAD if cp_body.is_none() => cp_body = Some(payload.data),
                wire_ts::PAYLOAD_I => tsi = Some(payload.data),
                wire_ts::PAYLOAD_R => tsr = Some(payload.data),
                _ => {}
            }
        }
        let (Some(sa_body), Some(cp_body), Some(tsi), Some(tsr)) = (sa_body, cp_body, tsi, tsr)
        else {
            return Err(Error::Incomplete);
        };
        let auth = reply.auth()?.ok_or(Error::Incomplete)?;
        if self.idr_len == 0 {
            return Err(Error::Incomplete);
        }
        if auth.method == wire_auth::SHARED_KEY_MIC {
            let secret = secret.ok_or(Error::AuthFailed)?;
            let mut want = [0u8; PRF_MAX_LEN];
            let n = auth_value(
                self.sa.suite.prf,
                secret,
                (real_message2, &self.ni),
                (self.sa.sk_p(false), &self.idr[..self.idr_len]),
                &mut want,
            )?;
            if !constant_time_eq(&want[..n], auth.data) {
                return Err(Error::AuthFailed);
            }
        } else {
            let mut maced_id = [0u8; PRF_MAX_LEN];
            let n = self.maced_idr(&mut maced_id)?;
            if !verify_signature(
                auth.method,
                auth.data,
                real_message2,
                &self.ni,
                &maced_id[..n],
            ) {
                return Err(Error::AuthFailed);
            }
        }

        let chosen = select::response(
            sa_body,
            wire_sa::PROTOCOL_ESP,
            4,
            &offers::esp(&self.spi_in, false),
        )?;
        let lease = config::lease(cp_body)?;
        // The assigned address is in TSi, the routes come from TSr
        // (RFC 7296, sections 2.9 and 2.19).
        ts::narrowed(&[ANY], tsi)?;
        ts::narrowed(&[ANY], tsr)?;
        if !ts::contains(tsi, lease.address)? {
            return Err(Error::NotNarrowed);
        }
        let route_count = ts::routes(tsr, routes)?;
        let spi_out: [u8; 4] = chosen.spi.try_into().map_err(|_| Error::SpiLength)?;
        let cipher = ChildSa::cipher_of(chosen.encr, chosen.key_bits, chosen.integ)?;
        let child = ChildSa::first(
            &self.sa,
            (&self.ni, &self.nr[..self.nr_len]),
            (spi_out, self.spi_in),
            cipher,
        )?;
        Ok(Established {
            lease,
            child,
            mobike: reply.mobike(),
            routes: route_count,
        })
    }

    /// Takes the ID for the next request and remembers it as the one we wait
    /// for (RFC 7296, section 2.2).
    fn next_kind(&mut self, response: bool) -> Kind {
        self.last_id = self.sa.window.next_request();
        Kind {
            exchange: IKE_AUTH,
            response,
            message_id: self.last_id,
        }
    }

    /// The AUTH payload body of the initiator: method 2 and the PRF value
    /// (RFC 7296, sections 2.15 and 3.8).
    fn auth_body(
        &self,
        secret: &[u8],
        real_message1: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut value = [0u8; PRF_MAX_LEN];
        let n = auth_value(
            self.sa.suite.prf,
            secret,
            (real_message1, &self.nr[..self.nr_len]),
            (self.sa.sk_p(true), &self.my_id[..self.my_id_len]),
            &mut value,
        )?;
        let auth = Auth {
            method: wire_auth::SHARED_KEY_MIC,
            data: &value[..n],
        };
        Ok(auth.write(out)?)
    }
}

/// A response to an IKE_AUTH request, opened and checked.
pub struct Reply<'a> {
    opened: Opened<'a>,
}

impl<'a> Reply<'a> {
    fn find(&self, kind: u8) -> Option<&'a [u8]> {
        self.opened
            .payloads()
            .flatten()
            .find(|p| p.kind == kind)
            .map(|p| p.data)
    }

    /// The AUTH payload, if there is one (RFC 7296, section 3.8). Its
    /// `data` of a signature method goes to `cert_auth::Signature::parse`.
    pub fn auth(&self) -> Result<Option<Auth<'a>>, Error> {
        match self.find(wire_auth::PAYLOAD) {
            Some(body) => Ok(Some(Auth::parse(body)?)),
            None => Ok(None),
        }
    }

    /// The EAP message of the server, if there is one (RFC 7296,
    /// section 3.16).
    pub fn eap(&self) -> Result<Option<Eap<'a>>, Error> {
        match self.find(eap::PAYLOAD) {
            Some(body) => Ok(Some(Eap::parse(body)?)),
            None => Ok(None),
        }
    }

    /// DER certificates of the server in the order they came: the first is
    /// its own (RFC 7296, section 3.6). Other encodings are skipped.
    pub fn certs(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.opened
            .payloads()
            .flatten()
            .filter(|p| p.kind == cert::PAYLOAD)
            .filter_map(|p| Cert::parse(p.data).ok())
            .filter(|c| c.encoding == cert::X509_SIGNATURE)
            .map(|c| c.data)
    }

    /// The server agreed to MOBIKE (RFC 4555, section 3.2).
    pub fn mobike(&self) -> bool {
        emit::find_notify(self.opened.payloads(), notify::MOBIKE_SUPPORTED).is_some()
    }
}

/// AUTH = prf(prf(secret, "Key Pad for IKEv2"), message | nonce |
/// prf(SK_p, ID')) (RFC 7296, section 2.15). `signed` is the first message
/// of the signer and the nonce of the other side; `maced` is SK_p of the
/// signer and its ID body.
fn auth_value(
    prf: Prf,
    secret: &[u8],
    signed: (&[u8], &[u8]),
    maced: (&[u8], &[u8]),
    out: &mut [u8; PRF_MAX_LEN],
) -> Result<usize, Error> {
    let mut key = [0u8; PRF_MAX_LEN];
    let key_len = prf.evaluate(secret, &[KEY_PAD], &mut key)?;
    let mut id_mac = [0u8; PRF_MAX_LEN];
    let id_len = prf.evaluate(maced.0, &[maced.1], &mut id_mac)?;
    let n = prf.evaluate(
        &key[..key_len],
        &[signed.0, signed.1, &id_mac[..id_len]],
        out,
    )?;
    key.fill(0);
    Ok(n)
}

/// Comparison without an early exit (RFC 7296, section 2.15).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::select;
    use crate::Suite;

    // RFC 7296, Section 3.9: Nonce Payload maximum length.
    // NR_MAX maximum length constant MUST be 256 octets.
    #[test]
    fn rfc7296_section_3_9_auth_nr_max_constant() {
        assert_eq!(NR_MAX, 256);
    }

    // RFC 7296, Section 3.5: Identification Payload maximum length.
    // ID_MAX payload body buffer limit MUST be 512 octets.
    #[test]
    fn rfc7296_section_3_5_auth_id_max_constant() {
        assert_eq!(ID_MAX, 512);
    }

    // RFC 7296, Section 2.15: Authentication of the IKE SA shared secret key pad.
    // KEY_PAD prefix string MUST be ASCII "Key Pad for IKEv2".
    #[test]
    fn rfc7296_section_2_15_auth_key_pad_constant() {
        assert_eq!(KEY_PAD, b"Key Pad for IKEv2");
    }

    // RFC 7296, Section 2.15: Constant-time byte comparison for MAC values.
    // constant_time_eq returns true when input slices have identical contents.
    #[test]
    fn rfc7296_section_2_15_constant_time_eq_matching_buffers() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"x", b"x"));
        assert!(constant_time_eq(
            b"secret_mac_key_bytes_12345",
            b"secret_mac_key_bytes_12345"
        ));
    }

    // RFC 7296, Section 2.15: Constant-time comparison length validation.
    // constant_time_eq returns false when buffer lengths do not match.
    #[test]
    fn rfc7296_section_2_15_constant_time_eq_length_mismatch() {
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    // RFC 7296, Section 2.15: Constant-time comparison byte mismatch.
    // constant_time_eq returns false when bytes differ at any index position.
    #[test]
    fn rfc7296_section_2_15_constant_time_eq_content_mismatch() {
        assert!(!constant_time_eq(b"zbc", b"abc"));
        assert!(!constant_time_eq(b"azc", b"abc"));
        assert!(!constant_time_eq(b"abz", b"abc"));
    }

    // RFC 7296, Section 2.15: Authentication payload hash calculation.
    // auth_value computes AUTH MAC using PRF and padded secret.
    #[test]
    fn rfc7296_section_2_15_auth_value_calculation_success() {
        let prf = Prf::HmacSha256;
        let secret = b"shared_secret_key_123";
        let signed = (b"real_message1_payloads".as_slice(), b"nonce_r_octets".as_slice());
        let maced = (b"sk_p_initiator_key_32_bytes_1234".as_slice(), b"idi_payload_bytes".as_slice());
        let mut out = [0u8; PRF_MAX_LEN];

        let len = auth_value(prf, secret, signed, maced, &mut out)
            .expect("auth_value calculated successfully");
        assert_eq!(len, 32);
        assert_ne!(&out[..len], &[0u8; 32]);
    }

    // RFC 7296, Section 2.2 & Section 2.15: Message ID calculation for request exchange.
    // next_kind allocates incrementing request Message ID and returns Kind with IKE_AUTH exchange type.
    #[test]
    fn rfc7296_section_2_2_handshake_next_kind_assignment() {
        let chosen = select::Chosen {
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
        let sa = IkeSa::initial(suite, &[0u8; 32], (&[1u8; 32], &[2u8; 32]), ([1u8; 8], [2u8; 8])).unwrap();
        let mut handshake = Handshake::new(sa, [1u8; NONCE_LEN], &[2u8; 32]).unwrap();

        let kind1 = handshake.next_kind(false);
        assert_eq!(kind1.exchange, IKE_AUTH);
        assert!(!kind1.response);
        assert_eq!(kind1.message_id, 1);

        let kind2 = handshake.next_kind(false);
        assert_eq!(kind2.message_id, 2);
    }

    // RFC 7296, Section 2.15 & Section 3.8: Initiator AUTH payload generation.
    // auth_body formats SHARED_KEY_MIC authentication method (2) and MAC data.
    #[test]
    fn rfc7296_section_2_15_handshake_auth_body_formatting() {
        let chosen = select::Chosen {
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
        let sa = IkeSa::initial(suite, &[0u8; 32], (&[1u8; 32], &[2u8; 32]), ([1u8; 8], [2u8; 8])).unwrap();
        let mut handshake = Handshake::new(sa, [1u8; NONCE_LEN], &[2u8; 32]).unwrap();
        handshake.my_id[..4].copy_from_slice(&[1, 0, 0, 0]);
        handshake.my_id_len = 8;

        let mut out = [0u8; 64];
        let len = handshake.auth_body(b"test_secret", b"message1", &mut out)
            .expect("auth body formatted successfully");
        assert!(len >= 36);
        assert_eq!(out[0], wire_auth::SHARED_KEY_MIC);
    }
}
