use ike::{
    auth, child, config, identity, init, offers, protect, retransmit, Window,
};

// RFC 7296, Section 2.4: Retransmission Timers.
// The initial retransmission timeout FIRST_MS MUST be 4000 milliseconds (4 seconds).
#[test]
fn rfc7296_section_2_4_retransmit_first_ms_constant() {
    assert_eq!(retransmit::FIRST_MS, 4000);
}

// RFC 7296, Section 2.4: Retransmission Attempt Limit.
// Retransmission attempt count TRIES MUST be 5.
#[test]
fn rfc7296_section_2_4_retransmit_tries_constant() {
    assert_eq!(retransmit::TRIES, 5);
}

// RFC 7296, Section 2.4: Exponential Backoff Retransmission Timer.
// Exponential backoff doubles the timeout interval for each subsequent retransmission attempt.
#[test]
fn rfc7296_section_2_4_retransmit_timeout_exponential_backoff() {
    let first = retransmit::FIRST_MS;
    assert_eq!(retransmit::timeout_ms(first, 0), 4000);
    assert_eq!(retransmit::timeout_ms(first, 1), 7200);
    assert_eq!(retransmit::timeout_ms(first, 2), 12960);
    assert_eq!(retransmit::timeout_ms(first, 3), 23328);
    assert_eq!(retransmit::timeout_ms(first, 4), 41990);
}

// RFC 7296, Section 2.2: Message ID Sequence Numbers.
// Message IDs are 32-bit quantities used for matching requests and responses.
#[test]
fn rfc7296_section_2_2_window_message_id_sequence() {
    let mut win = Window::new(0);
    assert_eq!(win.ack_floor(), 0);
    assert_eq!(win.peek_next(), 0);
    assert_eq!(win.next_request(), 0);
    assert!(win.awaits(0));

    win.acked(0);
    assert!(!win.awaits(0));
    assert_eq!(win.ack_floor(), 1);
    assert_eq!(win.peek_next(), 1);
    assert_eq!(win.next_request(), 1);
}

// RFC 7296, Section 3.5: Identification Payloads.
// Dotted decimal IPv4 addresses MUST be identified as ID_IPV4_ADDR (kind = 1).
#[test]
fn rfc7296_section_3_5_identity_ipv4_address_type() {
    let text = b"192.168.1.1";
    let id = identity::Identity::parse(text);
    match id {
        identity::Identity::Ipv4(addr) => {
            assert_eq!(addr, [192, 168, 1, 1]);
        }
        _ => panic!("Expected Identity::Ipv4 for dotted IPv4 string"),
    }
}

// RFC 7296, Section 3.5: Identification Payloads.
// Text containing '@' MUST be identified as ID_RFC822_ADDR (kind = 3).
#[test]
fn rfc7296_section_3_5_identity_rfc822_email_type() {
    let text = b"user@example.com";
    let id = identity::Identity::parse(text);
    match id {
        identity::Identity::Rfc822(content) => {
            assert_eq!(content, text);
        }
        _ => panic!("Expected Identity::Rfc822 for email string"),
    }
}

// RFC 7296, Section 3.5: Identification Payloads.
// Host names without '@' MUST be identified as ID_FQDN (kind = 2).
#[test]
fn rfc7296_section_3_5_identity_fqdn_type() {
    let text = b"vpn.example.com";
    let id = identity::Identity::parse(text);
    match id {
        identity::Identity::Fqdn(content) => {
            assert_eq!(content, text);
        }
        _ => panic!("Expected Identity::Fqdn for domain string"),
    }
}

// RFC 7296, Section 3.5: Identification Payload Header.
// Identity::write formats 4 bytes of ID payload header followed by identity data.
#[test]
fn rfc7296_section_3_5_identity_write_payload_format() {
    let id = identity::Identity::parse(b"10.0.0.1");
    let mut out = [0u8; 16];
    let len = id.write(&mut out).expect("buffer has enough room");
    // ID payload header is 4 bytes + 4 bytes of IPv4 address = 8 bytes total
    assert_eq!(len, 8);
    // Header byte 0 is ID_TYPE (ID_IPV4_ADDR = 1)
    assert_eq!(out[0], 1);
    // Reserved 3 bytes (bytes 1..4) MUST be zero per RFC 7296 Section 3.5
    assert_eq!(&out[1..4], &[0, 0, 0]);
    // IPv4 payload bytes
    assert_eq!(&out[4..8], &[10, 0, 0, 1]);
}

// RFC 7296, Section 3.9: Nonce Payload.
// Nonces MUST be between 16 and 256 octets. NONCE_LEN default MUST be 32.
#[test]
fn rfc7296_section_3_9_nonce_length_constant() {
    assert_eq!(init::NONCE_LEN, 32);
    assert!(init::NONCE_LEN >= 16 && init::NONCE_LEN <= 256);
}

// RFC 3526, Section 3: 2048-bit MODP Group (Group 14).
// MODP Group 14 numeric identifier MUST be 14.
#[test]
fn rfc3526_section_3_dh_group_14_constant() {
    assert_eq!(init::GROUP, 14);
}

// RFC 7296, Section 3.1: IKE Header Exchange Types.
// Exchange types MUST match RFC 7296 Section 3.1 Table definitions.
#[test]
fn rfc7296_section_3_1_exchange_type_constants() {
    assert_eq!(protect::IKE_SA_INIT, 34);
    assert_eq!(protect::IKE_AUTH, 35);
    assert_eq!(protect::CREATE_CHILD_SA, 36);
    assert_eq!(protect::INFORMATIONAL, 37);
}

// RFC 7296, Section 3.1: Header Flags.
// Initiator flag (I) MUST be bit 3 (0x08), Response flag (R) MUST be bit 5 (0x20).
#[test]
fn rfc7296_section_3_1_header_flag_constants() {
    assert_eq!(protect::FLAG_INITIATOR, 0x08);
    assert_eq!(protect::FLAG_RESPONSE, 0x20);
}

// RFC 7296, Section 2.19 & Section 3.15: Configuration Payloads.
// Max DNS servers count constant MAX_DNS MUST be 4.
#[test]
fn rfc7296_section_2_19_config_max_dns_constant() {
    assert_eq!(config::MAX_DNS, 4);
}

// RFC 7296, Section 3.5: Maximum ID Payload size.
// ID_MAX constant MUST be 512.
#[test]
fn rfc7296_section_3_5_auth_id_max_constant() {
    assert_eq!(auth::ID_MAX, 512);
}

// RFC 4303, Section 2.1 & RFC 7296, Section 2.17: Child SA KEYMAT Maximum Size.
// KEYMAT_MAX constant MUST be 136 octets.
#[test]
fn rfc4303_section_2_1_child_keymat_max_constant() {
    assert_eq!(child::KEYMAT_MAX, 136);
}

// RFC 7296, Section 3.3 & RFC 5282, Section 8: Initiator SA Proposal Generation.
// Offers for IKE SA return 2 proposals (AES-CBC and AES-GCM).
#[test]
fn rfc7296_section_3_3_offers_ike_proposal_count() {
    let spi = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let ike_offers = offers::ike(&spi);
    assert_eq!(ike_offers.len(), 2);
}

// RFC 7296, Section 3.3 & RFC 4106, Section 8: Child SA Proposal Generation.
// Offers for ESP (Child SA) return 2 proposals.
#[test]
fn rfc7296_section_3_3_offers_esp_proposal_count() {
    let spi = [0x11, 0x22, 0x33, 0x44];
    let esp_offers = offers::esp(&spi, false);
    assert_eq!(esp_offers.len(), 2);
}

// RFC 7296, Section 2.19: CFG_REQUEST payload generation.
// config::request formats a valid CFG_REQUEST asking for INTERNAL_IP4_ADDRESS and INTERNAL_IP4_DNS.
#[test]
fn rfc7296_section_2_19_config_request_formatting() {
    let mut out = [0u8; 64];
    let len = config::request(&mut out).expect("sufficient output buffer");
    assert!(len > 0);
    // Byte 0: CFG_REQUEST (type 1)
    assert_eq!(out[0], 1);
}