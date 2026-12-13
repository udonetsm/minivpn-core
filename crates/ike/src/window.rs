//! Message IDs of one IKE SA, RFC 7296, sections 2.1 and 2.2: each side
//! numbers its requests from zero, a response repeats the ID of its request,
//! and a request seen twice is a retransmission.

/// What a received request is (RFC 7296, section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The next request: process it and cache the response.
    Fresh,
    /// An old request: the peer did not get our response. The caller sends
    /// the cached response again or drops it (RFC 7296, section 2.1).
    Retransmission,
}

/// Counters of one IKE SA. A new IKE SA after a rekey starts a new window at
/// zero (RFC 7296, section 2.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// ID of the next request we send.
    next: u32,
    /// ID of the next request we expect from the peer.
    expect: u32,
    /// Requests below this ID are answered (or given up on).
    floor: u32,
}

impl Window {
    /// IDs of a new IKE SA start at `first`: 0 for IKE_SA_INIT, 1 when
    /// IKE_SA_INIT was done by an older object (RFC 7296, section 2.2).
    pub const fn new(first: u32) -> Self {
        Window {
            next: first,
            expect: 0,
            floor: first,
        }
    }

    /// Takes the ID for a request we are about to send (RFC 7296,
    /// section 2.2).
    pub fn next_request(&mut self) -> u32 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }

    /// True if `id` is a request of ours that has not been answered yet, so a
    /// response with it is expected (RFC 7296, section 2.2).
    pub fn awaits(&self, id: u32) -> bool {
        id >= self.floor && id < self.next
    }

    /// Marks the request `id` and all older ones as answered.
    pub fn acked(&mut self, id: u32) {
        if id >= self.floor {
            self.floor = id.wrapping_add(1);
        }
    }

    /// Lowest ID of ours that no response has covered; used to bound the
    /// retransmission of a final Delete (RFC 7296, section 1.4.1).
    pub fn ack_floor(&self) -> u32 {
        self.floor
    }

    /// Next ID `next_request` will give.
    pub fn peek_next(&self) -> u32 {
        self.next
    }

    /// Classifies a request of the peer. A gap is tolerated: a skipped ID can
    /// only mean a lost exchange we no longer wait for (RFC 7296, section 2.2).
    pub fn request(&mut self, id: u32) -> Request {
        if id < self.expect {
            Request::Retransmission
        } else {
            self.expect = id.wrapping_add(1);
            Request::Fresh
        }
    }
}
