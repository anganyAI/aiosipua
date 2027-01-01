//! SIP signaling without a transport or async runtime.
#![forbid(unsafe_code)]
pub mod auth;
pub mod dialog;
pub mod headers;
pub mod registration;
pub mod sdp;
pub mod session_timer;
pub mod transaction;
pub mod wire;
