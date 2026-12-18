use ike::ts::{contains, routes, Cidr};

// RFC 7296, Section 2.9: Traffic Selector Subnet Representation.
// Cidr represents IPv4 subnet address and prefix.
#[test]
fn rfc7296_section_2_9_ts_cidr_subnet_representation_integration() {
    let subnet = Cidr {
        address: [10, 0, 0, 0],
        prefix: 8,
    };
    assert_eq!(subnet.address, [10, 0, 0, 0]);
    assert_eq!(subnet.prefix, 8);
}

// RFC 7296, Section 2.9: Route Generation from TS Payload.
// Extracting routes from malformed TS payload header yields wire malformed error.
#[test]
fn rfc7296_section_2_9_ts_empty_routes_integration() {
    let empty_header = [0u8, 0, 0, 0];
    let mut out = [Cidr { address: [0; 4], prefix: 0 }; 4];
    assert!(matches!(routes(&empty_header, &mut out), Err(ike::Error::Wire(_))));
    assert!(matches!(contains(&empty_header, [192, 168, 1, 1]), Err(ike::Error::Wire(_))));
}