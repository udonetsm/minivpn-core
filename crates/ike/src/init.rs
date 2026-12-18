//! IKE_SA_INIT of the initiator, RFC 7296, sections 1.2 and 2.6: the request
//! with the COOKIE retry, and the response that makes the IKE SA keys.

use ike_crypto::DhGroup;
use ike_wire::{ke::Ke, nonce, notify, sa as wire_sa, Builder, Header, Payloads};

use crate::auth::Handshake;
use crate::emit;
use crate::offers;
use crate::protect::{FLAG_INITIATOR, FLAG_RESPONSE, IKE_SA_INIT};
use crate::random::Random;
use crate::sa::{IkeSa, Suite};
use crate::select;
use crate::Error;

/// Size of our nonce (RFC 7296, section 3.9 asks for 16 to 256 octets, and
/// at least half the key size of the PRF).
pub const NONCE_LEN: usize = 32;
/// The DH group of the IKE SA: 2048-bit MODP, group 14 (RFC 3526,
/// section 3).
pub const GROUP: u16 = wire_sa::DH_MODP_2048;
const DH: DhGroup = DhGroup::Modp2048;
/// Size of a group 14 public value or shared secret (RFC 3526, section 3).
const DH_LEN: usize = 256;
/// Octets of the private value of group 14 (RFC 3526, section 8).
const PRIVATE_LEN: usize = 40;

/// What the caller adds to the first message.
#[derive(Debug, Clone, Copy)]
pub struct Params<'a> {
    /// The COOKIE of a previous response; it goes first
    /// (RFC 7296, section 2.6).
    pub cookie: Option<&'a [u8]>,
    /// `nat::detection_hash(spi_i, zero SPI, source address, port)`
    /// (RFC 7296, section 2.23).
    pub nat_source: &'a [u8; 20],
    /// `nat::detection_hash(spi_i, zero SPI, server address, port)`.
    pub nat_destination: &'a [u8; 20],
    /// Value of SIGNATURE_HASH_ALGORITHMS, to ask for a signature method
    /// (RFC 7427, section 4); `None` when the login is by shared key.
    pub signature_hashes: Option<&'a [u8]>,
}

/// Source and destination NAT detection hashes of a message, if present
/// (RFC 7296, section 2.23).
pub type NatHashes<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// Values of the first exchange that the response needs. Made once and used
/// again for the COOKIE retry (RFC 7296, section 2.6).
pub struct Init {
    spi_i: [u8; 8],
    ni: [u8; NONCE_LEN],
    private: [u8; PRIVATE_LEN],
}

impl Init {
    /// Draws our SPI, nonce and private DH value (RFC 7296, sections 2.6,
    /// 2.10 and 2.12).
    pub fn new(rng: &mut dyn Random) -> Self {
        let mut init = Init {
            spi_i: [0; 8],
            ni: [0; NONCE_LEN],
            private: [0; PRIVATE_LEN],
        };
        // The initiator SPI must not be zero (RFC 7296, section 3.1). A
        // private value of 0 or 1 is refused by `DhGroup`; it has the
        // probability of 2^-319.
        while init.spi_i == [0; 8] {
            rng.fill(&mut init.spi_i);
        }
        rng.fill(&mut init.ni);
        rng.fill(&mut init.private);
        init
    }

    /// Our SPI: the caller needs it for the NAT detection hashes.
    pub fn spi_i(&self) -> &[u8; 8] {
        &self.spi_i
    }

    /// Writes the request into `out` and returns its size. These octets are
    /// RealMessage1 of AUTH (RFC 7296, section 2.15): the caller keeps them.
    pub fn request(&self, params: &Params, out: &mut [u8]) -> Result<usize, Error> {
        let header = Header {
            spi_i: self.spi_i,
            spi_r: [0; 8],
            next_payload: 0,
            exchange_type: IKE_SA_INIT,
            flags: FLAG_INITIATOR,
            message_id: 0,
        };
        let mut b = Builder::new(out, &header);
        if let Some(cookie) = params.cookie {
            emit::notify(&mut b, notify::COOKIE, cookie)?;
        }
        emit::sa(&mut b, &offers::ike(&[]))?;
        let mut public = [0u8; DH_LEN];
        DH.public(&self.private, &mut public)?;
        emit::ke(&mut b, GROUP, &public)?;
        emit::nonce(&mut b, &self.ni)?;
        emit::notify(&mut b, notify::NAT_DETECTION_SOURCE_IP, params.nat_source)?;
        emit::notify(
            &mut b,
            notify::NAT_DETECTION_DESTINATION_IP,
            params.nat_destination,
        )?;
        if let Some(hashes) = params.signature_hashes {
            emit::notify(&mut b, notify::SIGNATURE_HASH_ALGORITHMS, hashes)?;
        }
        Ok(b.finish()?)
    }

    /// The COOKIE of a response, if the responder asks for one: send the
    /// request again with it (RFC 7296, section 2.6).
    pub fn cookie<'a>(&self, msg: &'a [u8]) -> Result<Option<&'a [u8]>, Error> {
        let payloads = self.payloads(msg)?;
        Ok(emit::find_notify(payloads, notify::COOKIE).map(|n| n.data))
    }

    /// The NAT detection hashes of a response: source and destination
    /// (RFC 7296, section 2.23). Compare them with `nat::detection_hash`
    /// and `nat::same`; a mismatch means a NAT, so switch to port 4500.
    pub fn nat_hashes<'a>(&self, msg: &'a [u8]) -> Result<NatHashes<'a>, Error> {
        let payloads = self.payloads(msg)?;
        let find = |kind| emit::find_notify(payloads.clone(), kind).map(|n| n.data);
        Ok((
            find(notify::NAT_DETECTION_SOURCE_IP),
            find(notify::NAT_DETECTION_DESTINATION_IP),
        ))
    }

    /// Reads the response, derives the IKE SA keys and returns the state of
    /// the handshake (RFC 7296, sections 1.2 and 2.14).
    ///
    /// An error notification is `Peer`, or `InvalidKe` with the group the
    /// responder wants. A COOKIE is `Peer(COOKIE)`: ask `cookie` first.
    pub fn response(&self, msg: &[u8]) -> Result<Handshake, Error> {
        let header = Header::parse(msg)?;
        let payloads = self.payloads(msg)?;
        if header.spi_r == [0; 8] {
            // The responder SPI is never zero in a response
            // (RFC 7296, section 3.1).
            return Err(Error::BadHeader);
        }
        let (mut chosen, mut key, mut nr) = (None, None, None);
        for payload in payloads.clone() {
            let payload = payload?;
            match payload.kind {
                notify::PAYLOAD => {
                    let n = notify::Notify::parse(payload.data)?;
                    if n.kind == notify::COOKIE {
                        return Err(Error::Peer(n.kind));
                    }
                }
                wire_sa::PAYLOAD if chosen.is_none() => {
                    chosen = Some(select::response(
                        payload.data,
                        wire_sa::PROTOCOL_IKE,
                        0,
                        &offers::ike(&[]),
                    )?);
                }
                ike_wire::ke::PAYLOAD if key.is_none() => key = Some(Ke::parse(payload.data)?),
                nonce::PAYLOAD if nr.is_none() => nr = Some(nonce::parse(payload.data)?),
                _ => {}
            }
        }
        emit::peer_error(payloads)?;
        let (Some(chosen), Some(key), Some(nr)) = (chosen, key, nr) else {
            return Err(Error::Incomplete);
        };
        if chosen.dh != Some(GROUP) || key.group != GROUP || key.data.len() != DH_LEN {
            return Err(Error::NotOffered);
        }
        let suite = Suite::from_chosen(&chosen)?;
        let mut shared = [0u8; DH_LEN];
        DH.shared(&self.private, key.data, &mut shared)?;
        let sa = IkeSa::initial(suite, &shared, (&self.ni, nr), (self.spi_i, header.spi_r))?;
        shared.fill(0);
        Handshake::new(sa, self.ni, nr)
    }

    /// Checks the header of a response to our first message and returns its
    /// payloads, fully parsed (RFC 7296, sections 2.21.2 and 3.1).
    fn payloads<'a>(&self, msg: &'a [u8]) -> Result<Payloads<'a>, Error> {
        let header = Header::parse(msg)?;
        if header.spi_i != self.spi_i
            || header.exchange_type != IKE_SA_INIT
            || header.flags & FLAG_RESPONSE == 0
            || header.flags & FLAG_INITIATOR != 0
            || header.message_id != 0
        {
            return Err(Error::BadHeader);
        }
        let payloads = Payloads::parse(header.next_payload, &msg[ike_wire::HEADER_LEN..]);
        for payload in payloads.clone() {
            payload?;
        }
        Ok(payloads)
    }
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

    // RFC 3526, Section 3 & Section 8: 2048-bit MODP Group (Group 14) constants.
    // Group 14 DH public key and shared secret length must be 256 octets,
    // and private value length must be 40 octets.
    #[test]
    fn rfc3526_section_3_dh_constants_validation() {
        assert_eq!(DH_LEN, 256);
        assert_eq!(PRIVATE_LEN, 40);
        assert_eq!(GROUP, 14);
    }

    // RFC 7296, Section 3.9: Nonce payload length requirements.
    // Nonce length MUST be between 16 and 256 octets. NONCE_LEN is 32.
    #[test]
    fn rfc7296_section_3_9_nonce_len_constant() {
        assert_eq!(NONCE_LEN, 32);
        assert!(NONCE_LEN >= 16 && NONCE_LEN <= 256);
    }

    // RFC 7296, Section 3.1 & Section 2.6: Initiator SPI Generation.
    // The Initiator SPI MUST NOT be zero (all 8 bytes zero).
    #[test]
    fn rfc7296_section_3_1_init_new_spi_not_zero() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        assert_ne!(init.spi_i(), &[0u8; 8]);
    }

    // RFC 7296, Section 2.21.2 & Section 3.1: Header validation in response payloads parsing.
    // Response payload header must fail if spi_i does not match initiator SPI.
    #[test]
    #[allow(unused_mut)]
    fn rfc7296_section_3_1_payloads_header_spi_mismatch() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        let header = ike_wire::Header {
            spi_i: [0xff; 8], // Mismatched SPI
            spi_r: [0x02; 8],
            next_payload: 0,
            exchange_type: IKE_SA_INIT,
            flags: FLAG_RESPONSE,
            message_id: 0,
        };
        let mut buf = [0u8; 32];
        let b = ike_wire::Builder::new(&mut buf, &header);
        let len = b.finish().expect("header built");
        let res = init.payloads(&buf[..len]);
        assert_eq!(res.err(), Some(Error::BadHeader));
    }

    // RFC 7296, Section 3.1: Header flags validation in response payloads parsing.
    // Response payload header must fail if FLAG_RESPONSE (0x20) is absent.
    #[test]
    #[allow(unused_mut)]
    fn rfc7296_section_3_1_payloads_header_missing_response_flag() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        let header = ike_wire::Header {
            spi_i: *init.spi_i(),
            spi_r: [0x02; 8],
            next_payload: 0,
            exchange_type: IKE_SA_INIT,
            flags: 0, // Missing FLAG_RESPONSE
            message_id: 0,
        };
        let mut buf = [0u8; 32];
        let b = ike_wire::Builder::new(&mut buf, &header);
        let len = b.finish().expect("header built");
        let res = init.payloads(&buf[..len]);
        assert_eq!(res.err(), Some(Error::BadHeader));
    }

    // RFC 7296, Section 3.1: Header exchange type validation in response payloads parsing.
    // Response payload header must fail if exchange type is not IKE_SA_INIT (34).
    #[test]
    #[allow(unused_mut)]
    fn rfc7296_section_3_1_payloads_header_wrong_exchange_type() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        let header = ike_wire::Header {
            spi_i: *init.spi_i(),
            spi_r: [0x02; 8],
            next_payload: 0,
            exchange_type: 35, // IKE_AUTH instead of IKE_SA_INIT
            flags: FLAG_RESPONSE,
            message_id: 0,
        };
        let mut buf = [0u8; 32];
        let b = ike_wire::Builder::new(&mut buf, &header);
        let len = b.finish().expect("header built");
        let res = init.payloads(&buf[..len]);
        assert_eq!(res.err(), Some(Error::BadHeader));
    }

    // RFC 7296, Section 3.1: Message ID validation in IKE_SA_INIT response.
    // Message ID in IKE_SA_INIT MUST be 0. Non-zero Message ID returns BadHeader.
    #[test]
    #[allow(unused_mut)]
    fn rfc7296_section_3_1_payloads_header_nonzero_message_id() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        let header = ike_wire::Header {
            spi_i: *init.spi_i(),
            spi_r: [0x02; 8],
            next_payload: 0,
            exchange_type: IKE_SA_INIT,
            flags: FLAG_RESPONSE,
            message_id: 1, // Invalid non-zero message ID
        };
        let mut buf = [0u8; 32];
        let b = ike_wire::Builder::new(&mut buf, &header);
        let len = b.finish().expect("header built");
        let res = init.payloads(&buf[..len]);
        assert_eq!(res.err(), Some(Error::BadHeader));
    }

    // RFC 7296, Section 3.1: Zero Responder SPI validation in response.
    // Responder SPI in response MUST NOT be zero [0; 8].
    #[test]
    #[allow(unused_mut)]
    fn rfc7296_section_3_1_response_zero_responder_spi() {
        let mut rng = TestRng::new();
        let init = Init::new(&mut rng);
        let header = ike_wire::Header {
            spi_i: *init.spi_i(),
            spi_r: [0; 8], // Zero responder SPI is forbidden in responses
            next_payload: 0,
            exchange_type: IKE_SA_INIT,
            flags: FLAG_RESPONSE,
            message_id: 0,
        };
        let mut buf = [0u8; 32];
        let b = ike_wire::Builder::new(&mut buf, &header);
        let len = b.finish().expect("header built");
        let res = init.response(&buf[..len]);
        assert_eq!(res.err(), Some(Error::BadHeader));
    }
}
