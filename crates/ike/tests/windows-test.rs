use ike::window::{Request, Window};

// RFC 7296, Section 2.2: Message ID Sequence Numbers and Sliding Window.
// Window sequence tracks sent requests, pending responses, and sliding floor.
#[test]
fn rfc7296_section_2_2_window_message_id_lifecycle() {
    let mut win = Window::new(0);
    assert_eq!(win.ack_floor(), 0);
    assert_eq!(win.peek_next(), 0);

    let req_id = win.next_request();
    assert_eq!(req_id, 0);
    assert_eq!(win.peek_next(), 1);
    assert!(win.awaits(0));

    win.acked(0);
    assert!(!win.awaits(0));
    assert_eq!(win.ack_floor(), 1);
}

// RFC 7296, Section 2.1: Retransmission Detection.
// Retransmitted request with ID < expected ID MUST be classified as Retransmission.
#[test]
fn rfc7296_section_2_1_window_retransmission_detection() {
    let mut win = Window::new(0);
    assert_eq!(win.request(0), Request::Fresh);
    assert_eq!(win.request(0), Request::Retransmission);
    assert_eq!(win.request(1), Request::Fresh);
    assert_eq!(win.request(1), Request::Retransmission);
}