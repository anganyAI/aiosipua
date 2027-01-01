//! Python model and asyncio adapters live in src/aiosipua.
mod dialog;
mod headers;
mod registration;
mod sdp;
mod signaling;
mod transaction;
use aiosipua::wire::{self, Headers, StartLine};
use pyo3::{exceptions::PyValueError, prelude::*};

type Parsed = (
    Option<i64>,
    String,
    String,
    Headers,
    Vec<u8>,
    Option<(usize, usize)>,
);

#[pyfunction]
fn parse_message(data: &[u8]) -> PyResult<Parsed> {
    let (msg, actual) = wire::Message::parse_with_length(data).map_err(PyValueError::new_err)?;
    let (code, method, tail) = match msg.start {
        StartLine::Request { method, uri } => (None, method, uri),
        StartLine::Response { status, reason } => (Some(status), String::new(), reason),
    };
    let mismatch = wire::length(&msg.headers)
        .filter(|n| *n != actual)
        .map(|n| (actual, n));
    Ok((code, method, tail, msg.headers, msg.body, mismatch))
}

#[pyfunction]
fn encode_message(start: &str, headers: Headers, body: &[u8]) -> PyResult<Vec<u8>> {
    wire::encode(start, &headers, body).map_err(PyValueError::new_err)
}
#[pyfunction]
fn stream_length(header: &[u8]) -> PyResult<usize> {
    wire::stream_length(header).map_err(PyValueError::new_err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    headers::register(m)?;
    signaling::register(m)?;
    registration::register(m)?;
    dialog::register(m)?;
    transaction::register(m)?;
    sdp::register(m)?;
    m.add_function(wrap_pyfunction!(parse_message, m)?)?;
    m.add_function(wrap_pyfunction!(encode_message, m)?)?;
    m.add_function(wrap_pyfunction!(stream_length, m)?)?;
    m.add("COMPACT", wire::COMPACT.to_vec())?;
    m.add("MULTI", wire::MULTI.to_vec())?;
    m.add("REQUIRED", wire::REQUIRED.to_vec())?;
    m.add("MAX_HEADERS", wire::MAX_HEADERS)?;
    m.add("MAX_HEADER_BYTES", wire::MAX_HEADER_BYTES)?;
    m.add("MAX_BODY_BYTES", wire::MAX_BODY_BYTES)?;
    Ok(())
}
