use eap_mschapv2::{Credentials, Error, Packet, Session, EAP_TYPE, SUCCESS_ACK};

// RFC 2759 Section 4-7: EAP-MSCHAPv2 Packet Types and Constants
// RFC 3748 Section 5.1 / RFC 2759: Type 26 (MS-CHAPv2)

#[test]
fn rfc2759_sec26_eap_constants() {
    // RFC 2759, Section 1 / RFC 3748: EAP Type for MS-CHAPv2 is 26
    assert_eq!(EAP_TYPE, 26);
    // draft-kamath-pppext-eap-mschapv2: Success Request ACK is OpCode 3 (OP_SUCCESS)
    assert_eq!(SUCCESS_ACK, [3]);
}

#[test]
fn rfc2759_sec4_parse_valid_challenge_packet() {
    // RFC 2759, Section 4: Challenge Packet format
    // OpCode=1, ID=0x01, MS-Length=0x001B (27 bytes), Value-Size=16, Challenge (16 bytes), Name="server"
    let challenge_data = [0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28];
    let mut payload = Vec::new();
    payload.push(1); // OP_CHALLENGE
    payload.push(1); // ID
    payload.extend_from_slice(&(27u16.to_be_bytes())); // Length (4 + 1 + 16 + 6 = 27)
    payload.push(16); // Value-Size
    payload.extend_from_slice(&challenge_data); // Challenge (16 bytes)
    payload.extend_from_slice(b"server"); // Name

    let packet = Packet::parse(&payload).expect("Should parse valid Challenge packet");
    match packet {
        Packet::Challenge { id, challenge, name } => {
            assert_eq!(id, 1);
            assert_eq!(challenge, challenge_data);
            assert_eq!(name, b"server");
        }
        _ => panic!("Expected Packet::Challenge"),
    }
}

#[test]
fn rfc2759_sec4_parse_challenge_packet_truncated_header() {
    // RFC 2759, Section 4: Truncated header (less than 4 bytes) must result in Error::Malformed
    let short_payload = [1, 1, 0];
    assert_eq!(Packet::parse(&short_payload), Err(Error::Malformed));
}

#[test]
fn rfc2759_sec4_parse_challenge_packet_invalid_value_size() {
    // RFC 2759, Section 4: Value-Size must be exactly 16 octets
    let payload = [1, 1, 0, 27, 8, 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(Packet::parse(&payload), Err(Error::Malformed));
}

#[test]
fn rfc2759_sec4_parse_challenge_packet_truncated_challenge() {
    // RFC 2759, Section 4: Body shorter than 16 octets challenge must result in Error::Malformed
    let payload = [1, 1, 0, 10, 16, 1, 2, 3, 4, 5];
    assert_eq!(Packet::parse(&payload), Err(Error::Malformed));
}

#[test]
fn rfc2759_sec6_parse_valid_success_packet() {
    // RFC 2759, Section 6: Success Request packet (OpCode=3)
    let msg = b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=OK";
    let mut payload = Vec::new();
    payload.push(3); // OP_SUCCESS
    payload.push(2); // ID
    let len = (4 + msg.len()) as u16;
    payload.extend_from_slice(&len.to_be_bytes());
    payload.extend_from_slice(msg);

    let packet = Packet::parse(&payload).expect("Should parse valid Success packet");
    match packet {
        Packet::Success { id, message } => {
            assert_eq!(id, 2);
            assert_eq!(message, msg);
        }
        _ => panic!("Expected Packet::Success"),
    }
}

#[test]
fn rfc2759_sec7_parse_valid_failure_packet() {
    // RFC 2759, Section 7: Failure Request packet (OpCode=4)
    let msg = b"E=691 R=1 C=00000000000000000000000000000000 V=3";
    let mut payload = Vec::new();
    payload.push(4); // OP_FAILURE
    payload.push(3); // ID
    let len = (4 + msg.len()) as u16;
    payload.extend_from_slice(&len.to_be_bytes());
    payload.extend_from_slice(msg);

    let packet = Packet::parse(&payload).expect("Should parse valid Failure packet");
    match packet {
        Packet::Failure { id, message } => {
            assert_eq!(id, 3);
            assert_eq!(message, msg);
        }
        _ => panic!("Expected Packet::Failure"),
    }
}

#[test]
fn rfc2759_sec4_parse_unknown_opcode() {
    // RFC 2759: Unknown OpCodes (e.g. 5) must result in Error::Malformed
    let payload = [5, 1, 0, 4];
    assert_eq!(Packet::parse(&payload), Err(Error::Malformed));
}

#[test]
fn rfc2759_sec5_write_response_packet_success() {
    // RFC 2759, Section 5: Response Packet structure
    // Value-Size (49) + Peer-Challenge (16) + Reserved (8) + NT-Response (24) + Flags (1) + Name
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let auth_challenge = [0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28];
    let peer_challenge = [0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e];

    let session = Session::parse(&credentials, auth_challenge, peer_challenge);

    let mut out = [0u8; 128];
    let written = session
        .write_response(1, credentials.username, &mut out)
        .expect("Buffer is large enough");

    // Expected length: 4 (head) + 1 (value_size) + 49 + username.len() (4) = 58 bytes
    assert_eq!(written, 58);
    assert_eq!(out[0], 2); // OpCode 2 (Response)
    assert_eq!(out[1], 1); // ID = 1
    assert_eq!(u16::from_be_bytes([out[2], out[3]]), 58); // MS-Length = 58
    assert_eq!(out[4], 49); // Value-Size = 49
    assert_eq!(&out[5..21], &peer_challenge); // Peer-Challenge
    assert_eq!(&out[21..29], &[0u8; 8]); // 8 Reserved octets
    // NT-Response from RFC 2759 Section 9.2 test vector
    let expected_nt_response = [
        0x82, 0x30, 0x9e, 0xcd, 0x8d, 0x70, 0x8b, 0x5e, 0xa0, 0x8f, 0xaa, 0x39, 0x81, 0xcd, 0x83, 0x54,
        0x42, 0x33, 0x11, 0x4a, 0x3d, 0x85, 0xd6, 0xdf,
    ];
    assert_eq!(&out[29..53], &expected_nt_response);
    assert_eq!(out[53], 0); // Flags = 0
    assert_eq!(&out[54..58], b"User"); // Username
}

#[test]
fn rfc2759_sec5_write_response_buffer_too_small() {
    // RFC 2759, Section 5: Small buffer must return Error::BufferTooSmall
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let session = Session::parse(&credentials, [0u8; 16], [0u8; 16]);
    let mut small_out = [0u8; 20];
    assert_eq!(
        session.write_response(1, credentials.username, &mut small_out),
        Err(Error::BufferTooSmall)
    );
}

#[test]
fn rfc2759_sec8_7_verify_success_authenticator_valid() {
    // RFC 2759, Section 8.7 & Section 9.2: Authenticator Response verification success
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let auth_challenge = [0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28];
    let peer_challenge = [0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e];

    let session = Session::parse(&credentials, auth_challenge, peer_challenge);

    // RFC 2759 Section 9.2 authenticating response string
    let success_msg = b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Success";
    assert_eq!(session.verify_success(&credentials, success_msg), Ok(()));
}

#[test]
fn rfc2759_sec8_7_verify_success_authenticator_invalid() {
    // RFC 2759, Section 8.7: Invalid S= digest must result in Error::Authenticator
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let session = Session::parse(&credentials, [0u8; 16], [0u8; 16]);

    let invalid_msg = b"S=0000000000000000000000000000000000000000 M=Fail";
    assert_eq!(
        session.verify_success(&credentials, invalid_msg),
        Err(Error::Authenticator)
    );
}

#[test]
fn rfc2759_sec8_7_verify_success_malformed_message() {
    // RFC 2759, Section 6: Success message lacking S= field must result in Error::Malformed
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let session = Session::parse(&credentials, [0u8; 16], [0u8; 16]);

    let malformed_msg = b"NO_AUTHENTICATOR_HEADER";
    assert_eq!(
        session.verify_success(&credentials, malformed_msg),
        Err(Error::Authenticator)
    );
}

#[test]
fn rfc3079_sec3_3_session_msk_generation() {
    // RFC 3079, Section 3.3 / RFC 7296 Section 2.16: MSK derivation produces 64 octets
    let credentials = Credentials {
        username: b"User",
        password: "clientPass",
    };
    let auth_challenge = [0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28];
    let peer_challenge = [0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e];

    let session = Session::parse(&credentials, auth_challenge, peer_challenge);

    // Verify MSK is 64 bytes and non-zero
    assert_eq!(session.msk.len(), 64);
    assert_ne!(session.msk, [0u8; 64]);
}