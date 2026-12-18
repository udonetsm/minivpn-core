use ike::sa::{IkeSa, Suite};
use ike::select::Chosen;

// RFC 7296, Section 2.14: Keying Material for IKE SA.
// Creation of initial IKE SA initializes SPIs, algorithms, and window sequence.
#[test]
fn rfc7296_section_2_14_sa_initialization_integration() {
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
    let suite = Suite::from_chosen(&chosen).expect("suite created");
    let shared = [0u8; 32];
    let nonces = ([0x01u8; 32].as_slice(), [0x02u8; 32].as_slice());
    let spis = ([0x11u8; 8], [0x22u8; 8]);

    let sa = IkeSa::initial(suite, &shared, nonces, spis).expect("IkeSa initial created");
    assert_eq!(sa.spi_i(), &[0x11u8; 8]);
    assert_eq!(sa.spi_r(), &[0x22u8; 8]);
    assert!(sa.is_initiator());
    assert_eq!(sa.window.peek_next(), 1);
}

// RFC 7296, Section 2.18: Rekeying IKE SAs.
// Rekeyed IKE SA initializes Message ID sequence numbers starting at 0.
#[test]
fn rfc7296_section_2_18_sa_rekeying_integration() {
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
    let suite = Suite::from_chosen(&chosen).expect("suite created");
    let shared = [0u8; 32];
    let nonces = ([0x01u8; 32].as_slice(), [0x02u8; 32].as_slice());
    let spis = ([0x11u8; 8], [0x22u8; 8]);

    let old_sa = IkeSa::initial(suite, &shared, nonces, spis).expect("old sa created");
    let new_spis = ([0x55u8; 8], [0x66u8; 8]);
    let rekeyed = IkeSa::rekeyed(&old_sa, suite, &shared, nonces, new_spis, true)
        .expect("rekeyed sa created");

    assert_eq!(rekeyed.spi_i(), &[0x55u8; 8]);
    assert_eq!(rekeyed.spi_r(), &[0x66u8; 8]);
    assert!(rekeyed.is_initiator());
    assert_eq!(rekeyed.window.peek_next(), 0);
}