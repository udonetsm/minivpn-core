use ike::accept;
use ike::offers;
use ike::protect::{self, Kind, CREATE_CHILD_SA};
use ike::random::Random;
use ike::rekey::{IkeRekey};
use ike::sa::{IkeSa, Suite};
use ike::select::Chosen;
use ike::Error;
use ike_wire::sa as wire_sa;

struct DeterministicRng {
    seed: u8,
}

impl DeterministicRng {
    fn new(seed: u8) -> Self {
        Self { seed }
    }
}

impl Random for DeterministicRng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.seed;
            self.seed = self.seed.wrapping_add(1);
        }
    }
}

fn create_test_sa_pair() -> (IkeSa, IkeSa) {
    let chosen = Chosen {
        num: 1,
        spi: &[],
        encr: 12, // ENCR_AES_CBC
        key_bits: Some(128),
        integ: Some(12), // AUTH_HMAC_SHA2_256_128
        prf: Some(5),   // PRF_HMAC_SHA2_256
        dh: Some(14),   // DH_MODP_2048
        esn: None,
    };
    let suite = Suite::from_chosen(&chosen).unwrap();
    let shared = [0x55u8; 32];
    let nonces = ([0x11u8; 32].as_slice(), [0x22u8; 32].as_slice());
    let spis = ([0x01u8; 8], [0x02u8; 8]);

    let base_sa = IkeSa::initial(suite, &shared, nonces, spis).unwrap();
    let sa_initiator = IkeSa::rekeyed(&base_sa, suite, &shared, nonces, spis, true).unwrap();
    let sa_responder = IkeSa::rekeyed(&base_sa, suite, &shared, nonces, spis, false).unwrap();
    (sa_initiator, sa_responder)
}

fn emit_sa(chain: &mut ike_wire::Chain, offers: &[wire_sa::Offer]) -> Result<(), Error> {
    let mut body = [0u8; 512];
    let n = wire_sa::write(offers, &mut body)?;
    chain.append(wire_sa::PAYLOAD, &body[..n])?;
    Ok(())
}

fn emit_nonce(chain: &mut ike_wire::Chain, value: &[u8]) -> Result<(), Error> {
    let body = ike_wire::nonce::parse(value)?;
    chain.append(ike_wire::nonce::PAYLOAD, body)?;
    Ok(())
}

fn emit_ke(chain: &mut ike_wire::Chain, group: u16, data: &[u8]) -> Result<(), Error> {
    let mut body = [0u8; 512];
    let n = ike_wire::ke::Ke { group, data }.write(&mut body)?;
    chain.append(ike_wire::ke::PAYLOAD, &body[..n])?;
    Ok(())
}

// RFC 7296, Section 3.3.6: Request Proposal Acceptance for IKE SA.
// accept::request MUST pick the matching IKE proposal offered by standard offers::ike.
#[test]
fn rfc7296_section_3_3_6_accept_request_ike_proposal() {
    let spi = [0x01; 8];
    let offers = offers::ike(&spi);
    let mut body = [0u8; 512];
    let n = wire_sa::write(&offers, &mut body).expect("offers serialized");

    let choice = accept::request(&body[..n], wire_sa::PROTOCOL_IKE, 8, Some(14))
        .expect("IKE proposal accepted");
    assert_eq!(choice.num, 1);
    assert_eq!(choice.spi, &spi);
    assert_eq!(choice.encr, wire_sa::ENCR_AES_CBC);
    assert_eq!(choice.key_bits, 256);
    assert_eq!(choice.prf, Some(wire_sa::PRF_HMAC_SHA2_256));
    assert_eq!(choice.integ, Some(wire_sa::AUTH_HMAC_SHA2_256_128));
    assert_eq!(choice.dh, Some(wire_sa::DH_MODP_2048));

    let mut transforms = [wire_sa::Transform::new(0, 0, None); 5];
    let count = choice.transforms(&mut transforms);
    assert_eq!(count, 4);
}

// RFC 7296, Section 3.3.6: Request Proposal Acceptance for Child ESP SA.
// accept::request MUST pick the matching ESP proposal offered by standard offers::esp.
#[test]
fn rfc7296_section_3_3_6_accept_request_esp_proposal() {
    let spi = [0x01, 0x02, 0x03, 0x04];
    let offers = offers::esp(&spi, true);
    let mut body = [0u8; 512];
    let n = wire_sa::write(&offers, &mut body).expect("offers serialized");

    let choice = accept::request(&body[..n], wire_sa::PROTOCOL_ESP, 4, Some(14))
        .expect("ESP proposal accepted");
    assert_eq!(choice.num, 1);
    assert_eq!(choice.spi, &spi);
    assert_eq!(choice.encr, wire_sa::ENCR_AES_CBC);
    assert_eq!(choice.esn, Some(wire_sa::ESN_NONE));

    let mut transforms = [wire_sa::Transform::new(0, 0, None); 5];
    let count = choice.transforms(&mut transforms);
    assert!(count >= 3);
}

// RFC 7296, Section 2.18: IkeRekey response error handling (NotOffered).
// Response with unoffered DH group returns Error::NotOffered.
#[test]
fn rfc7296_section_2_18_rekey_response_error_not_offered() {
    let (mut sa_initiator, sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(6);
    let mut rekey = IkeRekey::new(&mut rng);

    let mut req_buf = [0u8; 2048];
    rekey
        .request(&mut sa_initiator, &mut rng, &mut req_buf)
        .expect("request generated");

    let kind = Kind {
        exchange: CREATE_CHILD_SA,
        response: true,
        message_id: rekey.message_id(),
    };
    let transforms = [
        wire_sa::Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
        wire_sa::Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
        wire_sa::Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
        wire_sa::Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
    ];
    let offer = wire_sa::Offer {
        num: 1,
        protocol: wire_sa::PROTOCOL_IKE,
        spi: &[0x02; 8],
        transforms: &transforms,
    };

    let mut resp_buf = [0u8; 2048];
    let resp_len = protect::seal(&sa_responder, kind, &mut rng, &mut resp_buf, |chain| {
        emit_sa(chain, &[offer])?;
        emit_nonce(chain, &[0x33; 32])?;
        emit_ke(chain, 15, &[0x44; 256]) // KE group 15 while chosen DH is 14
    })
    .expect("sealed unoffered DH");

    let res = rekey.response(&mut sa_initiator, &mut resp_buf[..resp_len]);
    assert_eq!(res.err(), Some(Error::NotOffered));
}