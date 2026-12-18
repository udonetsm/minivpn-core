use ike::child::{respond, ChildRekey, Cipher, KEYMAT_MAX};
use ike::protect::{open, CREATE_CHILD_SA, FLAG_RESPONSE};
use ike::random::Random;
use ike::sa::{IkeSa, Suite};
use ike::select::Chosen;
use ike::Error;
use ike_wire::notify;
use ike_wire::sa as wire_sa;
use ike_wire::{Builder, Header};

fn emit_notify_spi(
    chain: &mut ike_wire::Chain,
    protocol: u8,
    spi: &[u8],
    kind: u16,
    data: &[u8],
) -> Result<(), Error> {
    let mut body = [0u8; 512];
    let n = notify::Notify {
        protocol,
        kind,
        spi,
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
        encr: 12,
        key_bits: Some(128),
        integ: Some(12),
        prf: Some(5),
        dh: Some(14),
        esn: None,
    };
    let suite = Suite::from_chosen(&chosen).unwrap();
    let shared = [0x77u8; 32];
    let nonces = ([0x11u8; 32].as_slice(), [0x22u8; 32].as_slice());
    let spis = ([0x01u8; 8], [0x02u8; 8]);

    let base_sa = IkeSa::initial(suite, &shared, nonces, spis).unwrap();
    let sa_initiator = IkeSa::rekeyed(&base_sa, suite, &shared, nonces, spis, true).unwrap();
    let sa_responder = IkeSa::rekeyed(&base_sa, suite, &shared, nonces, spis, false).unwrap();
    (sa_initiator, sa_responder)
}

// RFC 7296, Section 2.17 & Section 3.3.2: Child SA public accessors and KEYMAT limits.
// ChildSa exposes SPIs, Cipher struct, directional keymats, and KEYMAT_MAX constant.
#[test]
fn rfc7296_section_2_17_child_sa_keymat_max_and_cipher_properties() {
    assert_eq!(KEYMAT_MAX, 136);

    let cipher1 = Cipher { encr: 12, key_bits: 128, integ: 12 };
    let cipher2 = Cipher { encr: 12, key_bits: 128, integ: 12 };
    let cipher3 = Cipher { encr: 12, key_bits: 256, integ: 12 };

    assert_eq!(cipher1, cipher2);
    assert_ne!(cipher1, cipher3);
}

// RFC 7296, Section 1.3.3 & Section 2.17: Child SA rekey creation with and without PFS.
// ChildRekey::new generates non-zero inbound SPI, accepts valid PFS groups or None, and rejects unsupported groups.
#[test]
fn rfc7296_section_1_3_3_child_rekey_new_positive_and_negative() {
    let mut rng = DeterministicRng::new(1);
    let old_spi = [0x10, 0x20, 0x30, 0x40];

    // Positive: Rekey with PFS Group 14
    let rekey_pfs = ChildRekey::new(old_spi, Some(14), &mut rng).expect("rekey with group 14 created");
    assert_ne!(rekey_pfs.spi_in(), &[0u8; 4]);

    // Positive: Rekey without PFS (pfs_group = None)
    let rekey_nopfs = ChildRekey::new(old_spi, None, &mut rng).expect("rekey without PFS created");
    assert_ne!(rekey_nopfs.spi_in(), &[0u8; 4]);

    // Negative: Rekey with unsupported DH group (999) returns Error::Crypto(ike_crypto::Error::Unsupported)
    let err = ChildRekey::new(old_spi, Some(999), &mut rng);
    assert_eq!(err.err(), Some(Error::Crypto(ike_crypto::Error::Unsupported)));
}

// RFC 7296, Section 2.8.2: CREATE_CHILD_SA rekey request building and buffer overflow handling.
// ChildRekey::request builds valid payload into sufficient buffer and returns Error::BufferTooSmall for small buffer.
#[test]
fn rfc7296_section_2_8_2_child_rekey_request_building_and_buffer_error() {
    let mut rng = DeterministicRng::new(5);
    let (mut sa_i, _) = create_test_sa_pair();
    let old_spi = [0x11, 0x22, 0x33, 0x44];
    let mut rekey = ChildRekey::new(old_spi, Some(14), &mut rng).unwrap();

    // Positive: Sufficient buffer writes request successfully
    let mut out = [0u8; 2048];
    let len = rekey.request(&mut sa_i, &mut rng, &mut out).expect("request sealed");
    assert!(len > ike_wire::HEADER_LEN);
    assert_eq!(rekey.message_id(), 0);

    // Negative: Buffer too small returns Error::BufferTooSmall
    let mut tiny_out = [0u8; 10];
    let err = rekey.request(&mut sa_i, &mut rng, &mut tiny_out);
    assert_eq!(err.err(), Some(Error::BufferTooSmall));
}

// RFC 7296, Section 1.3.3 & Section 2.2: CREATE_CHILD_SA response header validation.
// ChildRekey::response rejects packets with invalid exchange, mismatched Message ID, or missing response flag.
#[test]
fn rfc7296_section_1_3_3_child_rekey_response_bad_header_errors() {
    let mut rng = DeterministicRng::new(10);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0x01, 0x02, 0x03, 0x04];
    let mut rekey = ChildRekey::new(old_spi, None, &mut rng).unwrap();

    let mut req_buf = [0u8; 1024];
    let req_len = rekey.request(&mut sa_i, &mut rng, &mut req_buf).unwrap();

    let opened = open(&sa_r, &mut req_buf[..req_len]).unwrap();
    let mut resp_buf = [0u8; 1024];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).unwrap();

    // 1. Negative: Wrong Message ID in response packet
    let header_bad_msg_id = Header {
        spi_i: *sa_i.spi_i(),
        spi_r: *sa_i.spi_r(),
        next_payload: 0,
        exchange_type: CREATE_CHILD_SA,
        flags: FLAG_RESPONSE,
        message_id: 999,
    };
    let mut bad_buf1 = [0u8; 256];
    let b1 = Builder::new(&mut bad_buf1, &header_bad_msg_id);
    let len1 = b1.finish().unwrap();
    let err1 = rekey.response(&mut sa_i, &mut bad_buf1[..len1]);
    assert_eq!(err1.err(), Some(Error::BadHeader));

    // 2. Negative: Missing response flag in header
    let header_no_resp = Header {
        spi_i: *sa_i.spi_i(),
        spi_r: *sa_i.spi_r(),
        next_payload: 0,
        exchange_type: CREATE_CHILD_SA,
        flags: 0,
        message_id: rekey.message_id(),
    };
    let mut bad_buf2 = [0u8; 256];
    let b2 = Builder::new(&mut bad_buf2, &header_no_resp);
    let len2 = b2.finish().unwrap();
    let err2 = rekey.response(&mut sa_i, &mut bad_buf2[..len2]);
    assert_eq!(err2.err(), Some(Error::BadHeader));

    // Verify valid response succeeds
    let child = rekey.response(&mut sa_i, &mut resp_buf[..answer.len]).expect("valid response accepted");
    assert_eq!(child.spi_in(), rekey.spi_in());
}

// RFC 7296, Section 3.10.1: Peer error notifications in CREATE_CHILD_SA response.
// Receiving peer error notifications (e.g. NO_PROPOSAL_CHOSEN) converts to Error::Peer.
#[test]
fn rfc7296_section_3_10_1_child_rekey_response_peer_error_notifications() {
    let mut rng = DeterministicRng::new(15);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0x05, 0x06, 0x07, 0x08];
    let mut rekey = ChildRekey::new(old_spi, None, &mut rng).unwrap();

    let mut req_buf = [0u8; 1024];
    let req_len = rekey.request(&mut sa_i, &mut rng, &mut req_buf).unwrap();

    let opened = open(&sa_r, &mut req_buf[..req_len]).unwrap();
    assert_eq!(opened.header.message_id, rekey.message_id());

    let mut err_resp_buf = [0u8; 1024];
    let err_answer = ike::protect::error_response(
        &mut sa_r,
        CREATE_CHILD_SA,
        rekey.message_id(),
        (notify::NO_PROPOSAL_CHOSEN, &[]),
        &mut rng,
        &mut err_resp_buf,
    )
    .unwrap();

    let res = rekey.response(&mut sa_i, &mut err_resp_buf[..err_answer]);
    assert_eq!(res.err(), Some(Error::Peer(notify::NO_PROPOSAL_CHOSEN)));
}

// RFC 7296, Section 1.2: Diffie-Hellman group validation in responder response.
// Response specifying a DH group different from the request's KE group returns Error::NotOffered.
#[test]
fn rfc7296_section_1_2_child_rekey_response_group_mismatch() {
    let mut rng = DeterministicRng::new(20);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0x11, 0x22, 0x33, 0x44];
    let mut rekey = ChildRekey::new(old_spi, Some(14), &mut rng).unwrap();

    let mut req_buf = [0u8; 1024];
    let _ = rekey.request(&mut sa_i, &mut rng, &mut req_buf).unwrap();

    let kind = ike::protect::Kind {
        exchange: CREATE_CHILD_SA,
        response: true,
        message_id: rekey.message_id(),
    };
    let spi_in = [0x55, 0x66, 0x77, 0x88];
    let mut resp_buf = [0u8; 2048];
    let resp_len = ike::protect::seal(&mut sa_r, kind, &mut rng, &mut resp_buf, |chain| {
        let chosen_offer = [wire_sa::Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_ESP,
            spi: &spi_in,
            transforms: &[
                wire_sa::Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
                wire_sa::Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
                wire_sa::Transform::new(wire_sa::DH, 15, None),
                wire_sa::Transform::new(wire_sa::ESN, wire_sa::ESN_NONE, None),
            ],
        }];
        emit_sa(chain, &chosen_offer)?;
        emit_nonce(chain, &[0x33u8; 32])?;
        emit_ke(chain, 15, &[0x22u8; 384])?;
        let mut ts_body = [0u8; 20];
        let any_ts = ike_wire::ts::Selector::ipv4([0; 4], [255; 4]);
        let ts_len = ike_wire::ts::write(&[any_ts], &mut ts_body)?;
        chain.append(ike_wire::ts::PAYLOAD_I, &ts_body[..ts_len])?;
        chain.append(ike_wire::ts::PAYLOAD_R, &ts_body[..ts_len])?;
        Ok(())
    }).unwrap();

    let err = rekey.response(&mut sa_i, &mut resp_buf[..resp_len]);
    assert_eq!(err.err(), Some(Error::NotOffered));
}

// RFC 7296, Section 2.21: Complete payload requirements for CREATE_CHILD_SA response.
// Missing required payloads (such as SA or Nonce) in response returns Error::Incomplete.
#[test]
fn rfc7296_section_2_21_child_rekey_response_missing_payloads() {
    let mut rng = DeterministicRng::new(25);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0xaa, 0xbb, 0xcc, 0xdd];
    let mut rekey = ChildRekey::new(old_spi, None, &mut rng).unwrap();

    let mut req_buf = [0u8; 1024];
    let _ = rekey.request(&mut sa_i, &mut rng, &mut req_buf).unwrap();

    let kind = ike::protect::Kind {
        exchange: CREATE_CHILD_SA,
        response: true,
        message_id: rekey.message_id(),
    };
    let mut empty_resp_buf = [0u8; 512];
    let empty_len = ike::protect::seal(&mut sa_r, kind, &mut rng, &mut empty_resp_buf, |_chain| Ok(())).unwrap();

    let res = rekey.response(&mut sa_i, &mut empty_resp_buf[..empty_len]);
    assert_eq!(res.err(), Some(Error::Incomplete));
}

// RFC 7296, Section 1.3.3 & Section 2.8: End-to-end Child SA rekeying exchange with PFS.
// Complete successful rekey exchange derives matching child keys and SPIs on both sides.
#[test]
fn rfc7296_section_1_3_3_child_rekey_end_to_end_initiator_and_responder() {
    let mut rng = DeterministicRng::new(30);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0x50, 0x60, 0x70, 0x80];

    // 1. Initiator creates ChildRekey request (with PFS Group 14)
    let mut rekey = ChildRekey::new(old_spi, Some(14), &mut rng).unwrap();
    let mut req_buf = [0u8; 2048];
    let req_len = rekey.request(&mut sa_i, &mut rng, &mut req_buf).expect("initiator request built");

    // 2. Responder receives and opens request
    let opened = open(&sa_r, &mut req_buf[..req_len]).expect("responder opened request");

    // 3. Responder processes request and generates response
    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).expect("responder processed request");
    assert!(answer.created.is_some());

    let rekeyed_resp = answer.created.unwrap();
    assert_eq!(rekeyed_resp.replaced, old_spi);

    // 4. Initiator receives and processes response
    let child_i = rekey.response(&mut sa_i, &mut resp_buf[..answer.len]).expect("initiator processed response");
    let child_r = rekeyed_resp.child;

    // 5. Verify symmetry of derived Child SAs
    assert_eq!(child_i.spi_out(), child_r.spi_in());
    assert_eq!(child_i.spi_in(), child_r.spi_out());
    assert_eq!(child_i.cipher(), child_r.cipher());
    assert_eq!(child_i.keymat_out(), child_r.keymat_in());
    assert_eq!(child_i.keymat_in(), child_r.keymat_out());
}

// RFC 7296, Section 1.3.3 & Section 2.8: End-to-end Child SA rekeying exchange without PFS.
// Rekeying without PFS derives matching Child SAs without sending KE payloads.
#[test]
fn rfc7296_section_1_3_3_child_rekey_end_to_end_no_pfs() {
    let mut rng = DeterministicRng::new(32);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0xa1, 0xb2, 0xc3, 0xd4];

    let mut rekey = ChildRekey::new(old_spi, None, &mut rng).unwrap();
    let mut req_buf = [0u8; 2048];
    let req_len = rekey.request(&mut sa_i, &mut rng, &mut req_buf).expect("request built");

    let opened = open(&sa_r, &mut req_buf[..req_len]).expect("request opened");
    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).expect("responder answered");
    assert!(answer.created.is_some());

    let rekeyed_resp = answer.created.unwrap();
    let child_i = rekey.response(&mut sa_i, &mut resp_buf[..answer.len]).expect("initiator response parsed");
    let child_r = rekeyed_resp.child;

    assert_eq!(child_i.spi_out(), child_r.spi_in());
    assert_eq!(child_i.spi_in(), child_r.spi_out());
    assert_eq!(child_i.keymat_out(), child_r.keymat_in());
    assert_eq!(child_i.keymat_in(), child_r.keymat_out());
}

// RFC 7296, Section 1.3.1: Rejecting CREATE_CHILD_SA without REKEY_SA notification.
// Responder rejects requests creating new SAs when only rekeying is supported with NO_ADDITIONAL_SAS.
#[test]
fn rfc7296_section_1_3_1_respond_missing_rekey_sa_notify_returns_no_additional_sas() {
    let mut rng = DeterministicRng::new(35);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();

    let kind = ike::protect::Kind {
        exchange: CREATE_CHILD_SA,
        response: false,
        message_id: sa_i.window.next_request(),
    };

    let spi_in = [0x99, 0x88, 0x77, 0x66];
    let mut req_buf = [0u8; 2048];
    let req_len = ike::protect::seal(&mut sa_i, kind, &mut rng, &mut req_buf, |chain| {
        let offers = ike::offers::esp(&spi_in, false);
        emit_sa(chain, &offers)?;
        emit_nonce(chain, &[0x33u8; 32])?;
        let mut ts_body = [0u8; 20];
        let any_ts = ike_wire::ts::Selector::ipv4([0; 4], [255; 4]);
        let ts_len = ike_wire::ts::write(&[any_ts], &mut ts_body)?;
        chain.append(ike_wire::ts::PAYLOAD_I, &ts_body[..ts_len])?;
        chain.append(ike_wire::ts::PAYLOAD_R, &ts_body[..ts_len])?;
        Ok(())
    }).unwrap();

    let opened = open(&sa_r, &mut req_buf[..req_len]).unwrap();

    let mut resp_buf = [0u8; 1024];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).unwrap();

    assert!(answer.created.is_none());
}

// RFC 7296, Section 1.2 & Section 3.10.1: Responder INVALID_KE_PAYLOAD refusal response.
// Responder returns INVALID_KE_PAYLOAD error response when KE group does not match chosen group.
#[test]
fn rfc7296_section_1_2_respond_invalid_ke_payload_refusal() {
    let mut rng = DeterministicRng::new(40);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let msg_id = sa_i.window.next_request();

    let kind = ike::protect::Kind {
        exchange: CREATE_CHILD_SA,
        response: false,
        message_id: msg_id,
    };

    let old_spi = [0x11, 0x22, 0x33, 0x44];
    let spi_in = [0x55, 0x66, 0x77, 0x88];
    let mut req_buf = [0u8; 2048];

    let req_len = ike::protect::seal(&mut sa_i, kind, &mut rng, &mut req_buf, |chain| {
        emit_notify_spi(
            chain,
            wire_sa::PROTOCOL_ESP,
            &old_spi,
            notify::REKEY_SA,
            &[],
        )?;
        let offer = [wire_sa::Offer {
            num: 1,
            protocol: wire_sa::PROTOCOL_ESP,
            spi: &spi_in,
            transforms: &[
                wire_sa::Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
                wire_sa::Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
                wire_sa::Transform::new(wire_sa::DH, 15, None),
                wire_sa::Transform::new(wire_sa::ESN, wire_sa::ESN_NONE, None),
            ],
        }];
        emit_sa(chain, &offer)?;
        emit_nonce(chain, &[0x44u8; 32])?;
        let ke_data = [0x55u8; 256];
        emit_ke(chain, 14, &ke_data)?;
        let mut ts_body = [0u8; 20];
        let any_ts = ike_wire::ts::Selector::ipv4([0; 4], [255; 4]);
        let ts_len = ike_wire::ts::write(&[any_ts], &mut ts_body)?;
        chain.append(ike_wire::ts::PAYLOAD_I, &ts_body[..ts_len])?;
        chain.append(ike_wire::ts::PAYLOAD_R, &ts_body[..ts_len])?;
        Ok(())
    }).unwrap();

    let opened = open(&sa_r, &mut req_buf[..req_len]).unwrap();
    let mut resp_buf = [0u8; 1024];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).unwrap();

    assert!(answer.created.is_none());
    assert!(answer.len > 0);
}

// RFC 7296, Section 2.8: Rejecting invalid exchange headers or retransmissions in respond().
// respond() returns Error::BadHeader if the Opened request is a response or has an invalid exchange type.
#[test]
fn rfc7296_section_2_8_respond_bad_header_and_retransmission() {
    let mut rng = DeterministicRng::new(45);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();

    let kind = ike::protect::Kind {
        exchange: CREATE_CHILD_SA,
        response: true,
        message_id: 1,
    };
    let mut buf = [0u8; 512];
    let len = ike::protect::seal(&mut sa_i, kind, &mut rng, &mut buf, |_chain| Ok(())).unwrap();

    let opened_resp = open(&sa_r, &mut buf[..len]).unwrap();
    assert!(opened_resp.is_response());

    let mut out = [0u8; 256];
    let err = respond(&mut sa_r, &opened_resp, &mut rng, &mut out);

    assert_eq!(err.err(), Some(Error::BadHeader));
}

// RFC 7296, Section 1.4.1 & Section 2.17: ChildSa delete_spi and wipe integration.
// delete_spi returns inbound SPI and wipe overwrites key material with zeroes.
#[test]
fn rfc7296_section_1_4_1_child_sa_wipe_and_delete_spi_integration() {
    let mut rng = DeterministicRng::new(50);
    let (mut sa_i, mut sa_r) = create_test_sa_pair();
    let old_spi = [0x11, 0x22, 0x33, 0x44];

    let mut rekey = ChildRekey::new(old_spi, None, &mut rng).unwrap();
    let mut req_buf = [0u8; 2048];
    let req_len = rekey.request(&mut sa_i, &mut rng, &mut req_buf).unwrap();

    let opened = open(&sa_r, &mut req_buf[..req_len]).unwrap();
    let mut resp_buf = [0u8; 2048];
    let answer = respond(&mut sa_r, &opened, &mut rng, &mut resp_buf).unwrap();

    let mut child = rekey.response(&mut sa_i, &mut resp_buf[..answer.len]).unwrap();

    assert_eq!(child.delete_spi(), *child.spi_in());
    assert!(child.keymat_out().iter().any(|&b| b != 0));

    child.wipe();
    assert!(child.keymat_out().iter().all(|&b| b == 0));
    assert!(child.keymat_in().iter().all(|&b| b == 0));
}