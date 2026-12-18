//! INFORMATIONAL exchanges, RFC 7296, sections 1.4 and 2.4: the empty
//! request that checks the peer is alive (DPD), Delete, and notifications
//! such as the MOBIKE address update (RFC 4555, section 3.5).

use ike_wire::delete::{self, Delete};
use ike_wire::notify::{self, Notify};

use crate::emit;
use crate::protect::{self, Kind, Opened, INFORMATIONAL};
use crate::random::Random;
use crate::sa::IkeSa;
use crate::Error;

/// What an INFORMATIONAL message carries. The default is empty: the DPD
/// request, and the response to it (RFC 7296, section 1.4).
#[derive(Debug, Clone, Copy, Default)]
pub struct Items<'a> {
    /// Notifications: type and data, in the order to send them.
    pub notifies: &'a [(u16, &'a [u8])],
    /// Delete the IKE SA that carries the message (RFC 7296, section 1.4.1).
    pub delete_ike: bool,
    /// Delete these ESP SAs, given by our inbound SPIs (section 1.4.1).
    pub delete_child: &'a [[u8; 4]],
}

/// Writes an INFORMATIONAL request into `out`. Returns its Message ID and
/// size; the ID is what the response will carry (RFC 7296, section 2.2).
pub fn request(
    sa: &mut IkeSa,
    items: &Items,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<(u32, usize), Error> {
    let message_id = sa.window.next_request();
    let kind = Kind {
        exchange: INFORMATIONAL,
        response: false,
        message_id,
    };
    Ok((message_id, build(sa, kind, items, rng, out)?))
}

/// Writes the response to the INFORMATIONAL request `message_id` into `out`
/// and returns its size. Answer a Delete with the Delete of our inbound SPIs
/// of the same SAs (RFC 7296, section 1.4.1); a DPD request with `Items::default()`.
pub fn response(
    sa: &IkeSa,
    message_id: u32,
    items: &Items,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<usize, Error> {
    let kind = Kind {
        exchange: INFORMATIONAL,
        response: true,
        message_id,
    };
    build(sa, kind, items, rng, out)
}

fn build(
    sa: &IkeSa,
    kind: Kind,
    items: &Items,
    rng: &mut dyn Random,
    out: &mut [u8],
) -> Result<usize, Error> {
    protect::seal(sa, kind, rng, out, |chain| {
        for &(kind, data) in items.notifies {
            emit::notify(chain, kind, data)?;
        }
        let mut body = [0u8; 4 + 4 * MAX_SPIS];
        if items.delete_ike {
            let n = Delete::Ike.write(&mut body)?;
            chain.append(delete::PAYLOAD, &body[..n])?;
        }
        if !items.delete_child.is_empty() {
            if items.delete_child.len() > MAX_SPIS {
                return Err(Error::TooMany);
            }
            let n = Delete::Child {
                protocol: delete::PROTOCOL_ESP,
                spis: items.delete_child,
            }
            .write(&mut body)?;
            chain.append(delete::PAYLOAD, &body[..n])?;
        }
        Ok(())
    })
}

/// Most SPIs in one Delete payload we write (RFC 7296, section 3.11).
pub const MAX_SPIS: usize = 8;

/// True for a message without payloads: a DPD request (RFC 7296,
/// section 1.4).
pub fn is_empty(message: &Opened) -> bool {
    message.payloads().next().is_none()
}

/// The Delete payloads of a message, one item each (RFC 7296,
/// section 1.4.1). A damaged body is an `Err` item.
pub fn deletes<'a>(message: &Opened<'a>) -> impl Iterator<Item = Result<Delete<'a>, Error>> + 'a {
    message
        .payloads()
        .flatten()
        .filter(|p| p.kind == delete::PAYLOAD)
        .map(|p| Delete::parse(p.data).map_err(Error::from))
}

/// The notifications of a message (RFC 7296, section 3.10). A damaged body
/// is an `Err` item.
pub fn notifies<'a>(message: &Opened<'a>) -> impl Iterator<Item = Result<Notify<'a>, Error>> + 'a {
    message
        .payloads()
        .flatten()
        .filter(|p| p.kind == notify::PAYLOAD)
        .map(|p| Notify::parse(p.data).map_err(Error::from))
}
