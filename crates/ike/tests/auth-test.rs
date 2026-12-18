use ike::auth::{ Handshake, Login, ID_MAX};
use ike::identity::Identity;
use ike::init::{Init, Params};
use ike::protect::{FLAG_RESPONSE, IKE_SA_INIT};
use ike::random::Random;
use ike::Error;
use ike_wire::{sa as wire_sa,  Builder, Header};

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

fn create_test_handshake(rng: &mut DeterministicRng) -> (Init, Handshake, [u8; 1024], usize) {
    let init = Init::new(rng);
    let nat_src = [0u8; 20];
    let nat_dst = [0u8; 20];
    let params = Params {
        cookie: None,
        nat_source: &nat_src,
        nat_destination: &nat_dst,
        signature_hashes: None,
    };
    let mut real_msg1 = [0u8; 1024];
    let msg1_len = init.request(&params, &mut real_msg1).expect("request created");

    let header = Header {
        spi_i: *init.spi_i(),
        spi_r: [0x88; 8],
        next_payload: wire_sa::PAYLOAD,
        exchange_type: IKE_SA_INIT,
        flags: FLAG_RESPONSE,
        message_id: 0,
    };
    let mut buf = [0u8; 1024];
    let mut b = Builder::new(&mut buf, &header);
    let single_proposal = [wire_sa::Offer {
        num: 1,
        protocol: wire_sa::PROTOCOL_IKE,
        spi: &[],
        transforms: &[
            wire_sa::Transform::new(wire_sa::ENCR, wire_sa::ENCR_AES_CBC, Some(128)),
            wire_sa::Transform::new(wire_sa::PRF, wire_sa::PRF_HMAC_SHA2_256, None),
            wire_sa::Transform::new(wire_sa::INTEG, wire_sa::AUTH_HMAC_SHA2_256_128, None),
            wire_sa::Transform::new(wire_sa::DH, wire_sa::DH_MODP_2048, None),
        ],
    }];
    let mut sa_buf = [0u8; 256];
    let sa_len = wire_sa::write(&single_proposal, &mut sa_buf).unwrap();
    b.append(wire_sa::PAYLOAD, &sa_buf[..sa_len]).unwrap();

    let ke_bytes = [0x02u8; 256];
    let mut ke_buf = [0u8; 300];
    let ke_len = ike_wire::ke::Ke {
        group: wire_sa::DH_MODP_2048,
        data: &ke_bytes,
    }
    .write(&mut ke_buf)
    .unwrap();
    b.append(ike_wire::ke::PAYLOAD, &ke_buf[..ke_len]).unwrap();

    let nonce_bytes = [0x03u8; 32];
    let nonce_body = ike_wire::nonce::parse(&nonce_bytes).unwrap();
    b.append(ike_wire::nonce::PAYLOAD, nonce_body).unwrap();
    let len = b.finish().unwrap();
    let handshake = init.response(&buf[..len]).expect("handshake response created");
    (init, handshake, real_msg1, msg1_len)
}

// RFC 7296, Section 3.5: Maximum Identification Payload size.
// ID_MAX constant MUST be 512 bytes.
#[test]
fn rfc7296_section_3_5_auth_id_max_constant_value() {
    assert_eq!(ID_MAX, 512);
}

// RFC 7296, Section 3.5 & RFC 4555, Section 3.1: Login configuration struct.
// Login holds identity, optional PSK, and MOBIKE preference.
#[test]
fn rfc7296_section_3_5_login_configuration_psk_and_mobike() {
    let identity = Identity::Ipv4([192, 168, 1, 100]);
    let psk_bytes = b"my_secret_psk_key";
    let login = Login {
        identity,
        psk: Some(psk_bytes),
        mobike: true,
    };

    assert_eq!(login.psk, Some(psk_bytes.as_slice()));
    assert!(login.mobike);
}

// RFC 7296, Section 1.2 & Section 2.15: IKE_AUTH First Request with PSK.
// first_request formats encrypted IKE_AUTH request including IDi, AUTH, CP, MOBIKE, SA, TSi, TSr.
#[test]
fn rfc7296_section_1_2_handshake_first_request_psk_authentication() {
    let mut rng = DeterministicRng::new(1);
    let (_init, mut handshake, real_msg1, msg1_len) = create_test_handshake(&mut rng);

    let login = Login {
        identity: Identity::Ipv4([10, 0, 0, 1]),
        psk: Some(b"shared_key_secret"),
        mobike: true,
    };

    let mut out = [0u8; 2048];
    let len = handshake
        .first_request(&login, &real_msg1[..msg1_len], &mut rng, &mut out)
        .expect("first_request written successfully");

    assert!(len > ike_wire::HEADER_LEN);
    assert_ne!(handshake.nonce_i(), &[0u8; 32]);
}

// RFC 7296, Section 2.16: First request in EAP authentication mode.
// When login.psk is None (EAP authentication), first_request omits the AUTH payload.
#[test]
fn rfc7296_section_2_16_handshake_first_request_eap_mode_without_psk() {
    let mut rng = DeterministicRng::new(5);
    let (_init, mut handshake, real_msg1, msg1_len) = create_test_handshake(&mut rng);

    let login = Login {
        identity: Identity::Fqdn(b"user@example.com"),
        psk: None, // EAP mode
        mobike: false,
    };

    let mut out = [0u8; 2048];
    let len = handshake
        .first_request(&login, &real_msg1[..msg1_len], &mut rng, &mut out)
        .expect("first_request written successfully in EAP mode");

    assert!(len > ike_wire::HEADER_LEN);
}

// RFC 7296, Section 3.1: Output buffer space check for first_request.
// Insufficient buffer space returns Error::BufferTooSmall.
#[test]
fn rfc7296_section_3_1_handshake_first_request_buffer_too_small() {
    let mut rng = DeterministicRng::new(10);
    let (_init, mut handshake, real_msg1, msg1_len) = create_test_handshake(&mut rng);

    let login = Login {
        identity: Identity::Ipv4([10, 0, 0, 1]),
        psk: Some(b"psk"),
        mobike: false,
    };

    let mut tiny_buf = [0u8; 10];
    let res = handshake.first_request(&login, &real_msg1[..msg1_len], &mut rng, &mut tiny_buf);
    assert_eq!(res.err(), Some(Error::BufferTooSmall));
}

// RFC 7296, Section 2.16: Extended Authentication (EAP) request generation.
// eap_request formats an encrypted EAP payload in IKE_AUTH. Malformed EAP bytes return Error::Wire.
#[test]
fn rfc7296_section_2_16_handshake_eap_request_valid_and_malformed() {
    let mut rng = DeterministicRng::new(15);
    let (_init, mut handshake, _real_msg1, _msg1_len) = create_test_handshake(&mut rng);

    // 1. Malformed EAP payload (invalid code/header)
    let invalid_eap = [0x00u8; 2];
    let mut out1 = [0u8; 1024];
    let err = handshake.eap_request(&invalid_eap, &mut rng, &mut out1);
    assert!(matches!(err, Err(Error::Wire(_))));

    // 2. Valid EAP Response message (Code 2 = Response, ID 1, Length 5, Type 1 = Identity)
    let valid_eap = [0x02, 0x01, 0x00, 0x05, 0x01];
    let mut out2 = [0u8; 1024];
    let len = handshake
        .eap_request(&valid_eap, &mut rng, &mut out2)
        .expect("eap_request written");
    assert!(len > ike_wire::HEADER_LEN);
}

// RFC 7296, Section 2.16: Final request in EAP authentication flow.
// final_request computes AUTH payload using EAP Master Session Key (MSK).
#[test]
fn rfc7296_section_2_16_handshake_final_request_msk_auth() {
    let mut rng = DeterministicRng::new(20);
    let (_init, mut handshake, real_msg1, msg1_len) = create_test_handshake(&mut rng);

    let msk = [0x77u8; 64]; // 64-byte MSK from EAP
    let mut out = [0u8; 1024];
    let len = handshake
        .final_request(&msk, &real_msg1[..msg1_len], &mut rng, &mut out)
        .expect("final_request written");
    assert!(len > ike_wire::HEADER_LEN);
}

// RFC 7296, Section 2.15: maced_idr payload check requirement.
// maced_idr returns Error::Incomplete if called before IDr is received in reply.
#[test]
fn rfc7296_section_2_15_handshake_maced_idr_without_idr_returns_incomplete() {
    let mut rng = DeterministicRng::new(25);
    let (_init, handshake, _real_msg1, _msg1_len) = create_test_handshake(&mut rng);

    let mut prf_out = [0u8; ike_crypto::PRF_MAX_LEN];
    let res = handshake.maced_idr(&mut prf_out);
    assert_eq!(res.err(), Some(Error::Incomplete));
}

// RFC 7296, Section 2.2: Reply header validation.
// Handshake::reply rejects messages with exchange type mismatch returning Error::BadHeader.
#[test]
fn rfc7296_section_2_2_handshake_reply_bad_header_exchange_type_mismatch() {
    let mut rng = DeterministicRng::new(30);
    let (_init, mut handshake, real_msg1, msg1_len) = create_test_handshake(&mut rng);

    let login = Login {
        identity: Identity::Ipv4([10, 0, 0, 1]),
        psk: Some(b"psk"),
        mobike: false,
    };
    let mut req_buf = [0u8; 1024];
    handshake
        .first_request(&login, &real_msg1[..msg1_len], &mut rng, &mut req_buf)
        .expect("first_request sent");

    // Invalid response: exchange type IKE_SA_INIT (34) instead of IKE_AUTH (35)
    let bad_header = Header {
        spi_i: *handshake.sa().spi_i(),
        spi_r: *handshake.sa().spi_r(),
        next_payload: 0,
        exchange_type: IKE_SA_INIT,
        flags: FLAG_RESPONSE,
        message_id: 1,
    };
    let mut bad_msg = [0u8; 128];
    let b = Builder::new(&mut bad_msg, &bad_header);
    let len = b.finish().unwrap();

    let res = handshake.reply(&mut bad_msg[..len]);
    assert_eq!(res.err(), Some(Error::BadHeader));
}

// RFC 7296, Section 2.15: Accessors and lifetime management of Handshake.
// sa() returns reference to IkeSa, into_sa() transfers ownership of IkeSa.
#[test]
fn rfc7296_section_2_15_handshake_sa_accessors_and_into_sa() {
    let mut rng = DeterministicRng::new(35);
    let (_init, handshake, _real_msg1, _msg1_len) = create_test_handshake(&mut rng);
    let spi = *handshake.sa().spi_i();
    assert_eq!(&spi, handshake.into_sa().spi_i());}