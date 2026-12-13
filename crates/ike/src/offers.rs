//! The proposals this initiator sends (RFC 7296, sections 2.7 and 3.3):
//! AES-CBC with HMAC-SHA2-256 or HMAC-SHA1, and AES-GCM-16 with 256 or 128 bit
//! keys; DH group 14 for the IKE SA, and 15, 19, 14 for a Child SA with PFS.
//! ESN is always off (RFC 4303, section 2.2.1).

use ike_wire::sa::{self, Offer, Transform};

const fn encr(id: u16, bits: u16) -> Transform {
    Transform::new(sa::ENCR, id, Some(bits))
}
const fn plain(kind: u8, id: u16) -> Transform {
    Transform::new(kind, id, None)
}

/// IKE SA with AES-CBC (RFC 7296, section 3.3.2).
pub static IKE_CBC: [Transform; 7] = [
    encr(sa::ENCR_AES_CBC, 256),
    encr(sa::ENCR_AES_CBC, 128),
    plain(sa::PRF, sa::PRF_HMAC_SHA2_256),
    plain(sa::PRF, sa::PRF_HMAC_SHA1),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA2_256_128),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA1_96),
    plain(sa::DH, sa::DH_MODP_2048),
];
/// IKE SA with AES-GCM (RFC 5282, section 8; no integrity transform).
pub static IKE_GCM: [Transform; 5] = [
    encr(sa::ENCR_AES_GCM_16, 256),
    encr(sa::ENCR_AES_GCM_16, 128),
    plain(sa::PRF, sa::PRF_HMAC_SHA2_256),
    plain(sa::PRF, sa::PRF_HMAC_SHA1),
    plain(sa::DH, sa::DH_MODP_2048),
];
/// Child SA with AES-CBC (RFC 7296, section 3.3.2).
pub static ESP_CBC: [Transform; 5] = [
    encr(sa::ENCR_AES_CBC, 256),
    encr(sa::ENCR_AES_CBC, 128),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA2_256_128),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA1_96),
    plain(sa::ESN, sa::ESN_NONE),
];
/// Child SA with AES-GCM (RFC 4106, section 8).
pub static ESP_GCM: [Transform; 3] = [
    encr(sa::ENCR_AES_GCM_16, 256),
    encr(sa::ENCR_AES_GCM_16, 128),
    plain(sa::ESN, sa::ESN_NONE),
];
/// Child SA with AES-CBC and a DH exchange (RFC 7296, section 2.17).
pub static ESP_CBC_PFS: [Transform; 8] = [
    encr(sa::ENCR_AES_CBC, 256),
    encr(sa::ENCR_AES_CBC, 128),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA2_256_128),
    plain(sa::INTEG, sa::AUTH_HMAC_SHA1_96),
    plain(sa::DH, sa::DH_MODP_3072),
    plain(sa::DH, sa::DH_ECP_256),
    plain(sa::DH, sa::DH_MODP_2048),
    plain(sa::ESN, sa::ESN_NONE),
];
/// Child SA with AES-GCM and a DH exchange.
pub static ESP_GCM_PFS: [Transform; 6] = [
    encr(sa::ENCR_AES_GCM_16, 256),
    encr(sa::ENCR_AES_GCM_16, 128),
    plain(sa::DH, sa::DH_MODP_3072),
    plain(sa::DH, sa::DH_ECP_256),
    plain(sa::DH, sa::DH_MODP_2048),
    plain(sa::ESN, sa::ESN_NONE),
];

/// Proposals 1 (CBC) and 2 (GCM) of an IKE SA; `spi` is empty in
/// IKE_SA_INIT and the 8-octet SPI on an IKE SA rekey (RFC 7296,
/// sections 3.3.1 and 2.18).
pub fn ike(spi: &[u8]) -> [Offer<'_>; 2] {
    [
        Offer {
            num: 1,
            protocol: sa::PROTOCOL_IKE,
            spi,
            transforms: &IKE_CBC,
        },
        Offer {
            num: 2,
            protocol: sa::PROTOCOL_IKE,
            spi,
            transforms: &IKE_GCM,
        },
    ]
}

/// Proposals of a Child SA with the 4-octet inbound `spi`; `pfs` adds the
/// DH transforms of a rekey (RFC 7296, sections 2.8.2 and 3.3.1).
pub fn esp(spi: &[u8], pfs: bool) -> [Offer<'_>; 2] {
    let (cbc, gcm): (&[Transform], &[Transform]) = if pfs {
        (&ESP_CBC_PFS, &ESP_GCM_PFS)
    } else {
        (&ESP_CBC, &ESP_GCM)
    };
    [
        Offer {
            num: 1,
            protocol: sa::PROTOCOL_ESP,
            spi,
            transforms: cbc,
        },
        Offer {
            num: 2,
            protocol: sa::PROTOCOL_ESP,
            spi,
            transforms: gcm,
        },
    ]
}
