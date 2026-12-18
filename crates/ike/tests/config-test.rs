use ike::config::{request, MAX_DNS};

// RFC 7296, Section 2.19: Configuration Payloads.
// Max DNS servers count MAX_DNS constant MUST be 4.
#[test]
fn rfc7296_section_2_19_config_max_dns_integration() {
    assert_eq!(MAX_DNS, 4);
}

// RFC 7296, Section 2.19: CFG_REQUEST Payload Formatting.
// request() writes CFG_REQUEST payload asking for IPv4 address and DNS.
#[test]
fn rfc7296_section_2_19_config_request_integration() {
    let mut out = [0u8; 64];
    let len = request(&mut out).expect("request formatted successfully");
    assert!(len > 0);
    // Byte 0 of CP payload is CFG_REQUEST (kind 1)
    assert_eq!(out[0], 1);
}