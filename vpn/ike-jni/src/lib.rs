//! JNI binding of `ike` for the Java class `ru.minisip.vpn.Ike`.
//!
//! A handle is a pointer owned by one Java object; there is no global state.
//! Java owns every buffer and every Message ID flow. Java must not close a
//! handle while another call uses it, and must not use it afterwards.
//!
//! Return values of functions that fill a Java buffer: the size written,
//! or a negative code from `conv::code` (RFC 7296, section 2.21).

mod auth;
mod child;
mod conv;
mod eap;
mod info;
mod init;
mod mobility;
mod rekey;
mod rng;
mod sa;
mod traversal;
