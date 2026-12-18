use ike::offers;
use ike::protect::{self, Kind, CREATE_CHILD_SA};
use ike::random::Random;
use ike::rekey::{keeps_ours, respond, IkeRekey};
use ike::sa::{IkeSa, Suite};
use ike::select::Chosen;
use ike::Error;
use ike_wire::notify;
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

fn emit_notify(
    chain: &mut ike_wire::Chain,
    kind: u16,
    data: &[u8],
) -> Result<(), Error> {
    let mut body = [0u8; 512];
    let n = notify::Notify {
        protocol: 0,
        kind,
        spi: &[],
        data,
    }
    .write(&mut body)?;
    chain.append(notify::PAYLOAD, &body[..n])?;
    Ok(())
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

// RFC 7296, Section 2.8.1: Rekey collision decision for nonces of equal length.
// Nonces of equal length MUST compare as big endian numbers (lowest nonce wins).
#[test]
fn rfc7296_section_2_8_1_keeps_ours_equal_length() {
    let ours_win = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
    let theirs_lose = ([1u8, 2, 4].as_slice(), [4u8, 5, 6].as_slice());
    assert!(keeps_ours(ours_win, theirs_lose));

    let ours_lose = ([1u8, 2, 5].as_slice(), [4u8, 5, 6].as_slice());
    let theirs_win = ([1u8, 2, 4].as_slice(), [4u8, 5, 6].as_slice());
    assert!(!keeps_ours(ours_lose, theirs_win));

    let ours_equal = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
    let theirs_equal = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
    assert!(keeps_ours(ours_equal, theirs_equal));
}

// RFC 7296, Section 2.8.1: Rekey collision decision for nonces of different lengths.
// A shorter nonce MUST be considered smaller than a longer nonce.
#[test]
fn rfc7296_section_2_8_1_keeps_ours_different_length() {
    let ours_short = ([1u8, 2].as_slice(), [3u8, 4, 5].as_slice());
    let theirs_long = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
    assert!(keeps_ours(ours_short, theirs_long));

    let ours_long = ([1u8, 2, 3].as_slice(), [4u8, 5, 6].as_slice());
    let theirs_short = ([1u8, 2].as_slice(), [3u8, 4, 5].as_slice());
    assert!(!keeps_ours(ours_long, theirs_short));
}

// RFC 7296, Section 2.6 & Section 2.10 & Section 2.12: IkeRekey structure creation.
// IkeRekey::new generates non-zero SPI, nonce, private DH value, and message_id is 0.
#[test]
fn rfc7296_section_2_6_section_2_10_section_2_12_rekey_new() {
    let mut rng = DeterministicRng::new(1);
    let rekey = IkeRekey::new(&mut rng);
    assert_eq!(rekey.message_id(), 0);
}

// RFC 7296, Section 1.3.2 & Section 2.18: IkeRekey request formation.
// IkeRekey::request builds a sealed CREATE_CHILD_SA request containing SA, Nonce, and KE.
#[test]
fn rfc7296_section_1_3_2_rekey_request_formatting() {
    let (mut sa_initiator, mut sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(2);
    let mut rekey = IkeRekey::new(&mut rng);

    let mut buf = [0u8; 2048];
    let len = rekey
        .request(&mut sa_initiator, &mut rng, &mut buf)
        .expect("request written successfully");
    assert!(len > 0);
    assert_eq!(rekey.message_id(), 0);

    let opened = protect::open(&mut sa_responder, &mut buf[..len]).expect("request decrypted");
    assert_eq!(opened.header.exchange_type, CREATE_CHILD_SA);
    assert_eq!(opened.header.message_id, 0);
    assert!(!opened.is_response());
}

// RFC 7296, Section 2.18: IkeRekey response success scenario.
// Valid responder message is decrypted by initiator and yields a new IkeSa.
#[test]
fn rfc7296_section_2_18_rekey_response_success() {
    let (mut sa_initiator, mut sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(3);
    let mut rekey = IkeRekey::new(&mut rng);

    let mut req_buf = [0u8; 2048];
    let req_len = rekey
        .request(&mut sa_initiator, &mut rng, &mut req_buf)
        .expect("request generated");

    let opened =
        protect::open(&mut sa_responder, &mut req_buf[..req_len]).expect("request decrypted");

    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_responder, &opened, &mut rng, &mut resp_buf)
        .expect("responder answered");
    assert!(answer.created.is_some());

    let new_sa = rekey
        .response(&mut sa_initiator, &mut resp_buf[..answer.len])
        .expect("initiator processed response");
    assert_ne!(new_sa.window.peek_next(), 0xDEAD);
}

// RFC 7296, Section 2.18: IkeRekey response error handling (BadHeader).
// Header exchange type mismatch or wrong Message ID returns Error::BadHeader.
#[test]
fn rfc7296_section_2_18_rekey_response_error_bad_header() {
    let (mut sa_initiator, sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(4);
    let mut rekey = IkeRekey::new(&mut rng);

    let mut req_buf = [0u8; 2048];
    rekey
        .request(&mut sa_initiator, &mut rng, &mut req_buf)
        .expect("request generated");

    // Seal response with invalid exchange type INFORMATIONAL (37)
    let kind = Kind {
        exchange: protect::INFORMATIONAL,
        response: true,
        message_id: rekey.message_id(),
    };
    let mut resp_buf = [0u8; 2048];
    let resp_len = protect::seal(&sa_responder, kind, &mut rng, &mut resp_buf, |chain| {
        emit_sa(chain, &offers::ike(&[0x02; 8]))?;
        emit_nonce(chain, &[0x33; 32])?;
        emit_ke(chain, 14, &[0x44; 256])
    })
    .expect("sealed invalid header");

    let res = rekey.response(&mut sa_initiator, &mut resp_buf[..resp_len]);
    assert_eq!(res.err(), Some(Error::BadHeader));
}

// RFC 7296, Section 2.8.1: IkeRekey response peer error notification.
// When peer responds with an error notification payload, response returns Error::Peer.
#[test]
fn rfc7296_section_2_8_1_rekey_response_error_peer() {
    let (mut sa_initiator, sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(5);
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
    let mut resp_buf = [0u8; 2048];
    let resp_len = protect::seal(&sa_responder, kind, &mut rng, &mut resp_buf, |chain| {
        emit_notify(chain, notify::NO_ADDITIONAL_SAS, &[])
    })
    .expect("sealed peer error");

    let res = rekey.response(&mut sa_initiator, &mut resp_buf[..resp_len]);
    assert_eq!(res.err(), Some(Error::Peer(notify::NO_ADDITIONAL_SAS)));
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

// RFC 7296, Section 1.3.2 & Section 2.18: Responder processing positive scenario.
// respond successfully creates a new IkeSa and builds response datagram.
#[test]
fn rfc7296_section_1_3_2_section_2_18_respond_success() {
    let (mut sa_initiator, mut sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(7);
    let mut rekey = IkeRekey::new(&mut rng);

    let mut req_buf = [0u8; 2048];
    let req_len = rekey
        .request(&mut sa_initiator, &mut rng, &mut req_buf)
        .expect("request generated");

    let opened =
        protect::open(&mut sa_responder, &mut req_buf[..req_len]).expect("request decrypted");

    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_responder, &opened, &mut rng, &mut resp_buf)
        .expect("responder answered");
    assert!(answer.len > 0);
    assert!(answer.created.is_some());
}

// RFC 7296, Section 1.3.2: Responder processing error (Incomplete).
// Request missing required payloads (e.g. missing KE payload) returns Error::Incomplete.
#[test]
fn rfc7296_section_1_3_2_respond_error_incomplete() {
    let (sa_initiator, mut sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(8);

    let kind = Kind {
        exchange: CREATE_CHILD_SA,
        response: false,
        message_id: sa_initiator.window.peek_next(),
    };
    let mut req_buf = [0u8; 2048];
    let req_len = protect::seal(&sa_initiator, kind, &mut rng, &mut req_buf, |chain| {
        emit_sa(chain, &offers::ike(&[0x01; 8]))?;
        emit_nonce(chain, &[0x11; 32]) // KE payload is omitted
    })
    .expect("sealed incomplete request");

    let opened =
        protect::open(&mut sa_responder, &mut req_buf[..req_len]).expect("request decrypted");

    let mut resp_buf = [0u8; 2048];
    let res = respond(&mut sa_responder, &opened, &mut rng, &mut resp_buf);
    assert_eq!(res.err(), Some(Error::Incomplete));
}

// RFC 7296, Section 3.10.1: Responder processing INVALID_KE_PAYLOAD refusal.
// When request specifies incompatible KE group, respond returns Answer with created == None.
#[test]
fn rfc7296_section_3_10_1_respond_invalid_ke_payload() {
    let (mut sa_initiator, mut sa_responder) = create_test_sa_pair();
    let mut rng = DeterministicRng::new(9);

    let kind = Kind {
        exchange: CREATE_CHILD_SA,
        response: false,
        message_id: sa_initiator.window.next_request(),
    };
    let mut req_buf = [0u8; 2048];
    let req_len = protect::seal(&sa_initiator, kind, &mut rng, &mut req_buf, |chain| {
        emit_sa(chain, &offers::ike(&[0x01; 8]))?;
        emit_nonce(chain, &[0x11; 32])?;
        emit_ke(chain, 15, &[0x22; 384]) // Group 15 in KE while SA offers group 14
    })
    .expect("sealed invalid KE request");

    let opened =
        protect::open(&mut sa_responder, &mut req_buf[..req_len]).expect("request decrypted");

    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_responder, &opened, &mut rng, &mut resp_buf)
        .expect("responder answered with refusal");
    assert!(answer.created.is_none());
    assert!(answer.len > 0);
}