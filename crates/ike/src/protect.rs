//! Whole protected messages of an IKE SA: building and encrypting one,
//! checking and decrypting one, RFC 7296, sections 3.1 and 3.14.

use ike_wire::{Builder, Chain, Header, Payloads, Sk, SK};

use crate::emit;

use crate::random::Random;
use crate::sa::IkeSa;
use crate::Error;

/// Initiator flag (RFC 7296, section 3.1).
pub const FLAG_INITIATOR: u8 = 0x08;
/// Response flag (RFC 7296, section 3.1).
pub const FLAG_RESPONSE: u8 = 0x20;

// Exchange Types (RFC 7296, section 3.1).
pub const IKE_SA_INIT: u8 = 34;
pub const IKE_AUTH: u8 = 35;
pub const CREATE_CHILD_SA: u8 = 36;
pub const INFORMATIONAL: u8 = 37;

/// Room for the inner payloads before encryption. A CREATE_CHILD_SA with a
/// group 15 KE is the biggest message and needs about 700 octets.
pub const INNER_MAX: usize = 2048;

/// Identity of a message to build (RFC 7296, section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub exchange: u8,
    pub response: bool,
    pub message_id: u32,
}

/// Builds an `SK` message into `out` and returns its size.
///
/// `fill` appends the inner payloads. The IV comes from `rng`, so it is
/// fresh for every message (RFC 7296, section 3.14; RFC 5282, section 3.1).
pub fn seal<F>(
    sa: &IkeSa,
    kind: Kind,
    rng: &mut dyn Random,
    out: &mut [u8],
    fill: F,
) -> Result<usize, Error>
where
    F: FnOnce(&mut Chain) -> Result<(), Error>,
{
    let mut inner = [0u8; INNER_MAX];
    let mut chain = Chain::new(&mut inner);
    fill(&mut chain)?;
    let (first, inner_len) = chain.finish();

    let alg = sa.suite.alg;
    let flags = (if sa.initiator { FLAG_INITIATOR } else { 0 })
        | (if kind.response { FLAG_RESPONSE } else { 0 });
    let header = Header {
        spi_i: sa.spi_i,
        spi_r: sa.spi_r,
        next_payload: 0,
        exchange_type: kind.exchange,
        flags,
        message_id: kind.message_id,
    };
    let layout = Builder::new(out, &header).finish_sk(
        first,
        alg.iv_len(),
        alg.data_len(inner_len),
        alg.icv_len(),
    )?;
    rng.fill(&mut out[layout.iv.clone()]);
    let data_at = layout.data.start;
    out[data_at..data_at + inner_len].copy_from_slice(&inner[..inner_len]);
    // The checksum covers the Length that `finish_sk` already set.
    let total = layout.icv.end;
    sa.send
        .seal(&mut out[..total], layout.iv.start, inner_len)?;
    inner.fill(0);
    Ok(total)
}

/// A message that passed every check of its IKE SA.
#[derive(Debug, Clone)]
pub struct Opened<'a> {
    pub header: Header,
    first: u8,
    body: &'a [u8],
}

impl<'a> Opened<'a> {
    /// The inner payloads, already known to be well formed
    /// (RFC 7296, section 2.21.2).
    pub fn payloads(&self) -> Payloads<'a> {
        Payloads::parse(self.first, self.body)
    }

    /// True if the message is a response (RFC 7296, section 3.1).
    pub fn is_response(&self) -> bool {
        self.header.flags & FLAG_RESPONSE != 0
    }
}

/// Checks a datagram against `sa`, verifies and decrypts it in place.
///
/// The SPIs must be those of the SA and the Initiator flag must be the
/// opposite of ours (RFC 7296, section 3.1). The whole payload chain is
/// validated, so a later iteration cannot fail (section 2.21.2). Message IDs
/// are the caller's business: see `Window`.
pub fn open<'a>(sa: &IkeSa, msg: &'a mut [u8]) -> Result<Opened<'a>, Error> {
    let header = Header::parse(msg)?;
    let from_initiator = header.flags & FLAG_INITIATOR != 0;
    if header.spi_i != sa.spi_i
        || header.spi_r != sa.spi_r
        || header.next_payload != SK
        || from_initiator == sa.initiator
    {
        return Err(Error::BadHeader);
    }
    let alg = sa.suite.alg;
    let layout = Sk::parse(msg, alg.iv_len(), alg.icv_len())?;
    let inner = sa.recv.open(msg, layout.iv.start)?;
    let msg: &'a [u8] = msg;
    let body = &msg[inner];
    for payload in Payloads::parse(layout.first, body) {
        payload?;
    }
    Ok(Opened {
        header,
        first: layout.first,
        body,
    })
}

/// What a responder function did with a request: it wrote `len` octets of
/// response into the caller's buffer, and `created` holds what the exchange
/// made, or is `None` when the response is a rejection
/// (RFC 7296, sections 1.3 and 2.21).
pub struct Answer<T> {
    pub len: usize,
    pub created: Option<T>,
}

impl<T> Answer<T> {
    pub(crate) fn rejected(len: usize) -> Self {
        Answer { len, created: None }
    }
}

/// Writes a response that only carries an error notification, for example
/// NO_ADDITIONAL_SAS (RFC 7296, section 1.3) or NO_PROPOSAL_CHOSEN
/// (section 3.10.1), and returns its size. `message_id` is the one of the
/// request (section 2.2).
pub fn error_response(
    sa: &IkeSa,
    exchange: u8,
    message_id: u32,
    notification: (u16, &[u8]),
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<usize, Error> {
    let kind = Kind {
        exchange,
        response: true,
        message_id,
    };
    seal(sa, kind, rng, out, |chain| {
        emit::notify(chain, notification.0, notification.1)
    })
}
