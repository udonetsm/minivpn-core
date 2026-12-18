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

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7296, Section 2.1: Message Exchange and Retransmissions.
    // Request enum MUST implement Debug, Clone, Copy, PartialEq, and Eq traits.
    #[test]
    fn rfc7296_section_2_1_request_enum_traits() {
        let req1 = Request::Fresh;
        let req2 = req1; // Copy
        let req3 = req1.clone(); // Clone
        assert_eq!(req1, req2);
        assert_eq!(req1, req3);
        assert_ne!(Request::Fresh, Request::Retransmission);
    }

    // RFC 7296, Section 2.2: Message ID Sequence Numbers.
    // Window struct MUST initialize with starting ID and implement Debug, Clone, Copy, PartialEq, Eq.
    #[test]
    fn rfc7296_section_2_2_window_new_and_traits() {
        let win1 = Window::new(0);
        let win2 = win1; // Copy
        let win3 = win1.clone(); // Clone
        assert_eq!(win1, win2);
        assert_eq!(win1, win3);
        assert_eq!(win1.peek_next(), 0);
        assert_eq!(win1.ack_floor(), 0);
    }

    // RFC 7296, Section 2.2: Message ID Sequence Numbers.
    // next_request MUST return current ID and increment next Message ID sequentially.
    #[test]
    fn rfc7296_section_2_2_window_next_request_sequence() {
        let mut win = Window::new(1);
        assert_eq!(win.peek_next(), 1);
        assert!(!win.awaits(1));

        let id0 = win.next_request();
        assert_eq!(id0, 1);
        assert_eq!(win.peek_next(), 2);
        assert!(win.awaits(1));
        assert!(!win.awaits(2));

        let id1 = win.next_request();
        assert_eq!(id1, 2);
        assert_eq!(win.peek_next(), 3);
        assert!(win.awaits(1));
        assert!(win.awaits(2));
    }

    // RFC 7296, Section 2.2: Message ID Sequence Numbers.
    // acked MUST update ack_floor and clear awaiting state for completed requests.
    #[test]
    fn rfc7296_section_2_2_window_acked_and_floor() {
        let mut win = Window::new(0);
        let id0 = win.next_request();
        let id1 = win.next_request();

        assert_eq!(id0, 0);
        assert_eq!(id1, 1);
        assert!(win.awaits(0));
        assert!(win.awaits(1));
        assert_eq!(win.ack_floor(), 0);

        win.acked(0);
        assert_eq!(win.ack_floor(), 1);
        assert!(!win.awaits(0));
        assert!(win.awaits(1));

        win.acked(1);
        assert_eq!(win.ack_floor(), 2);
        assert!(!win.awaits(1));
    }

    // RFC 7296, Section 2.1: Message Exchange and Retransmission Detection.
    // request MUST return Fresh for new IDs and Retransmission for previously seen IDs.
    #[test]
    fn rfc7296_section_2_1_window_request_classification() {
        let mut win = Window::new(0);
        assert_eq!(win.request(0), Request::Fresh);
        assert_eq!(win.request(0), Request::Retransmission);
        assert_eq!(win.request(1), Request::Fresh);
        assert_eq!(win.request(0), Request::Retransmission);
        assert_eq!(win.request(1), Request::Retransmission);
    }
}
