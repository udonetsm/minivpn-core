//! EAP-MSCHAPv2 client side: the MS-CHAP-V2 exchange of RFC 2759 carried in
//! EAP (RFC 3748, sections 4.1 and 5, Type 26) and the MPPE keys of RFC 3079 that
//! become the MSK for IKEv2 (RFC 7296, section 2.16).
//!
//! The input is the Type-Data of an EAP Request, as `ike_wire::eap::Eap`
//! gives it; the output is the Type-Data of the EAP Response. No state is
//! kept here: `Session` is the caller's, and so is the random Peer-Challenge.
#![no_std]
#![forbid(unsafe_code)]

mod prim;

/// EAP Type of MS-CHAPv2 (draft-kamath-pppext-eap-mschapv2).
pub const EAP_TYPE: u8 = 26;

/// Type-Data of the acknowledgement of a Success request: OpCode 3 alone
/// (draft-kamath-pppext-eap-mschapv2).
pub const SUCCESS_ACK: [u8; 1] = [OP_SUCCESS];

// OpCodes (draft-kamath-pppext-eap-mschapv2; RFC 2759, sections 4 to 7).
const OP_CHALLENGE: u8 = 1;
const OP_RESPONSE: u8 = 2;
const OP_SUCCESS: u8 = 3;
const OP_FAILURE: u8 = 4;

/// OpCode, MS-CHAPv2-ID and MS-Length.
const HEAD_LEN: usize = 4;
/// Length of the challenge values (RFC 2759, sections 4 and 5).
const CHALLENGE_LEN: usize = 16;
/// Length of the NT-Response (RFC 2759, section 8.5).
const NT_RESPONSE_LEN: usize = 24;
/// Value-Size of a Response: Peer-Challenge, 8 reserved octets, NT-Response
/// and Flags (RFC 2759, section 5).
const RESPONSE_VALUE_LEN: usize = 49;
/// "S=" and 40 hexadecimal digits (RFC 2759, section 8.7).
const AUTH_RESPONSE_LEN: usize = 42;

// Magic constants (RFC 2759, section 8.7; RFC 3079, section 3.4).
const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
const MPPE_MASTER: &[u8] = b"This is the MPPE Master Key";
const SEND_CLIENT: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const RECV_CLIENT: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

/// Errors of the MS-CHAPv2 exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A message is shorter than its fields say (RFC 2759, sections 4 to 7).
    Malformed,
    /// The output buffer is too small.
    BufferTooSmall,
    /// The server's Authenticator Response is wrong: it does not know the
    /// password, so the login is not trusted (RFC 2759, section 8.7).
    Authenticator,
}

/// A message of the server (RFC 2759, sections 4, 6 and 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet<'a> {
    /// Challenge: the Authenticator Challenge and the server name
    /// (RFC 2759, section 4).
    Challenge {
        id: u8,
        challenge: [u8; CHALLENGE_LEN],
        name: &'a [u8],
    },
    /// Success with its message, `S=<hex> M=<text>` (RFC 2759, section 6).
    Success { id: u8, message: &'a [u8] },
    /// Failure with its message, `E=<code> R=<retry> ...` (RFC 2759,
    /// section 7): a wrong login or password.
    Failure { id: u8, message: &'a [u8] },
}

impl<'a> Packet<'a> {
    /// Parses the Type-Data of an EAP Request of Type 26.
    ///
    /// MS-Length may be shorter than the data (padding is dropped); a Response
    /// OpCode or an unknown one is `Malformed`.
    pub fn doit(type_data: &'a [u8]) -> Result<Self, Error> {
        let [op, id, hi, lo, ..] = *type_data else {
            return Err(Error::Malformed);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let data = type_data
            .get(..len)
            .filter(|_| len >= HEAD_LEN)
            .ok_or(Error::Malformed)?;
        let body = &data[HEAD_LEN..];
        match op {
            OP_CHALLENGE => {
                // Value-Size, Challenge, Name (RFC 2759, section 4).
                let [size, rest @ ..] = body else {
                    return Err(Error::Malformed);
                };
                if usize::from(*size) != CHALLENGE_LEN || rest.len() < CHALLENGE_LEN {
                    return Err(Error::Malformed);
                }
                let (challenge, name) = rest.split_at(CHALLENGE_LEN);
                Ok(Packet::Challenge {
                    id,
                    challenge: challenge.try_into().map_err(|_| Error::Malformed)?,
                    name,
                })
            }
            OP_SUCCESS => Ok(Packet::Success { id, message: body }),
            OP_FAILURE => Ok(Packet::Failure { id, message: body }),
            _ => Err(Error::Malformed),
        }
    }
}

/// The identity of the login (RFC 2759, sections 5 and 8).
#[derive(Debug, Clone, Copy)]
pub struct Credentials<'a> {
    /// User name as sent, the same octets in the Response and in the
    /// challenge hash (RFC 2759, section 8.2).
    pub username: &'a [u8],
    /// Password; it is hashed as UTF-16LE (RFC 2759, section 8.3).
    pub password: &'a str,
}

/// Secrets and values of one login, owned by the caller from the Challenge to
/// the Success. The keys must be wiped by the caller.
#[derive(Debug, Clone)]
pub struct Session {
    auth_challenge: [u8; CHALLENGE_LEN],
    peer_challenge: [u8; CHALLENGE_LEN],
    nt_response: [u8; NT_RESPONSE_LEN],
    /// The MSK for the AUTH payload of IKE_AUTH (RFC 7296, section 2.16),
    /// 64 octets.
    pub msk: [u8; 64],
}

impl Session {
    /// Answers a Challenge (RFC 2759, section 8.1): computes the NT-Response
    /// and the MSK. `peer_challenge` must be 16 fresh random octets.
    pub fn doit(
        credentials: &Credentials,
        auth_challenge: [u8; CHALLENGE_LEN],
        peer_challenge: [u8; CHALLENGE_LEN],
    ) -> Self {
        let password_hash = prim::nt_hash(credentials.password);
        let challenge = challenge_hash(&peer_challenge, &auth_challenge, credentials.username);
        let nt_response = nt_response(&password_hash, &challenge);
        let msk = msk(&password_hash, &nt_response);
        Session {
            auth_challenge,
            peer_challenge,
            nt_response,
            msk,
        }
    }

    /// Writes the Type-Data of the Response to the Challenge `id`
    /// (RFC 2759, section 5) and returns its size.
    pub fn write_response(&self, id: u8, username: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let len = HEAD_LEN + 1 + RESPONSE_VALUE_LEN + username.len();
        let wire_len = u16::try_from(len).map_err(|_| Error::Malformed)?;
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[0] = OP_RESPONSE;
        out[1] = id;
        out[2..HEAD_LEN].copy_from_slice(&wire_len.to_be_bytes());
        out[HEAD_LEN] = RESPONSE_VALUE_LEN as u8;
        let value = &mut out[HEAD_LEN + 1..HEAD_LEN + 1 + RESPONSE_VALUE_LEN];
        value[..16].copy_from_slice(&self.peer_challenge);
        // Reserved, must be zero (RFC 2759, section 5).
        value[16..24].fill(0);
        value[24..48].copy_from_slice(&self.nt_response);
        // Flags, must be zero (RFC 2759, section 5).
        value[48] = 0;
        out[HEAD_LEN + 1 + RESPONSE_VALUE_LEN..].copy_from_slice(username);
        Ok(len)
    }

    /// Checks the Authenticator Response in the message of a Success
    /// (RFC 2759, section 8.7). The check ignores letter case, as the digits
    /// are hexadecimal.
    pub fn verify_success(&self, credentials: &Credentials, message: &[u8]) -> Result<(), Error> {
        let want = authenticator_response(
            &prim::md4_16(&prim::nt_hash(credentials.password)),
            &self.nt_response,
            &self.peer_challenge,
            &self.auth_challenge,
            credentials.username,
        );
        match message.get(..AUTH_RESPONSE_LEN) {
            Some(got) if got.eq_ignore_ascii_case(&want) => Ok(()),
            _ => Err(Error::Authenticator),
        }
    }
}

/// ChallengeHash: the first 8 octets of SHA-1(Peer-Challenge |
/// Authenticator-Challenge | UserName) (RFC 2759, section 8.2).
fn challenge_hash(peer: &[u8; 16], auth: &[u8; 16], username: &[u8]) -> [u8; 8] {
    let digest = prim::sha1(&[peer, auth, username]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// ChallengeResponse: the password hash padded with zeros to 21 octets, cut
/// into three DES keys that each encrypt the challenge
/// (RFC 2759, sections 8.5 and 8.6).
fn nt_response(password_hash: &[u8; 16], challenge: &[u8; 8]) -> [u8; NT_RESPONSE_LEN] {
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(password_hash);
    let mut out = [0u8; NT_RESPONSE_LEN];
    for (key, block) in padded.chunks_exact(7).zip(out.chunks_exact_mut(8)) {
        let key: &[u8; 7] = key.try_into().expect("chunks of seven");
        block.copy_from_slice(&prim::des_block(key, challenge));
    }
    out
}

/// GenerateAuthenticatorResponse: `S=` and the upper-case hexadecimal of
/// SHA-1(SHA-1(PasswordHashHash | NT-Response | Magic1) | ChallengeHash |
/// Magic2) (RFC 2759, section 8.7).
fn authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; NT_RESPONSE_LEN],
    peer: &[u8; 16],
    auth: &[u8; 16],
    username: &[u8],
) -> [u8; AUTH_RESPONSE_LEN] {
    let digest = prim::sha1(&[password_hash_hash, nt_response, MAGIC1]);
    let challenge = challenge_hash(peer, auth, username);
    let response = prim::sha1(&[&digest, &challenge, MAGIC2]);
    let mut out = [0u8; AUTH_RESPONSE_LEN];
    out[..2].copy_from_slice(b"S=");
    for (pair, byte) in out[2..].chunks_exact_mut(2).zip(response) {
        pair[0] = b"0123456789ABCDEF"[usize::from(byte >> 4)];
        pair[1] = b"0123456789ABCDEF"[usize::from(byte & 0x0f)];
    }
    out
}

/// The MSK: the 128-bit MPPE send and receive keys of the client followed by
/// 32 zero octets (RFC 3079, sections 3.3 and 3.4;
/// draft-kamath-pppext-eap-mschapv2).
fn msk(password_hash: &[u8; 16], nt_response: &[u8; NT_RESPONSE_LEN]) -> [u8; 64] {
    // MasterKey = first 16 octets of SHA-1(PasswordHashHash | NT-Response |
    // Magic1) (RFC 3079, section 3.3).
    let master = prim::sha1(&[&prim::md4_16(password_hash), nt_response, MPPE_MASTER]);
    let mut out = [0u8; 64];
    out[..16].copy_from_slice(&start_key(&master[..16], SEND_CLIENT));
    out[16..32].copy_from_slice(&start_key(&master[..16], RECV_CLIENT));
    out
}

/// GetAsymmetricStartKey for 128 bits: the first 16 octets of
/// SHA-1(MasterKey | 40 zeros | Magic | 40 x 0xF2) (RFC 3079, section 3.4).
fn start_key(master: &[u8], magic: &[u8]) -> [u8; 16] {
    let digest = prim::sha1(&[master, &[0u8; 40], magic, &[0xf2u8; 40]]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}
