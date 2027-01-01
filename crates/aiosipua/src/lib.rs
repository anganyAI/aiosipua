//! SIP signaling without a transport or async runtime.
#![forbid(unsafe_code)]
pub mod auth;
pub mod call;
pub mod dialog;
pub mod headers;
pub mod registration;
pub mod routing;
pub mod sdp;
pub mod session_timer;
pub mod signaling;
pub mod transaction;
pub mod wire;
