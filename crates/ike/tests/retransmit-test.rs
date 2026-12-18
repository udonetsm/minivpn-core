use ike::retransmit::{timeout_ms, FIRST_MS, TRIES};

// RFC 7296, Section 2.4: Retransmission Timer Configuration.
// Verify FIRST_MS and TRIES constants for IKE SA retransmission policy.
#[test]
fn rfc7296_section_2_4_retransmit_timer_configuration_integration() {
    assert_eq!(FIRST_MS, 4000);
    assert_eq!(TRIES, 5);
}

// RFC 7296, Section 2.4: Retransmission Backoff Sequence.
// Verify sequential timeout progression for 5 attempts.
#[test]
fn rfc7296_section_2_4_retransmit_timer_sequence_integration() {
    let timeouts: [u32; 5] = [
        timeout_ms(FIRST_MS, 0),
        timeout_ms(FIRST_MS, 1),
        timeout_ms(FIRST_MS, 2),
        timeout_ms(FIRST_MS, 3),
        timeout_ms(FIRST_MS, 4),
    ];
    assert_eq!(timeouts, [4000, 7200, 12960, 23328, 41990]);
}