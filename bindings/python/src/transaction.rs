use aiosipua::{
    headers, session_timer,
    transaction::{self, Expiry, State},
};
use pyo3::prelude::*;
#[pyfunction]
fn transaction_state(method: &str, status: i64) -> Option<&'static str> {
    State::after(method, status).map(State::as_str)
}
#[pyfunction]
fn expired(proceeding: bool, age: f64, linger: f64, proceeding_max: f64) -> bool {
    Expiry {
        linger,
        proceeding_max,
    }
    .expired(proceeding, age)
}
#[pyfunction]
fn branch(via: &str) -> Option<&str> {
    transaction::branch(via)
}
#[pyfunction]
fn cseq_method(value: &str) -> Option<&str> {
    let method = headers::cseq(value).1;
    (!method.is_empty()).then_some(method)
}
#[pyfunction]
fn parse_session_expires(raw: &str) -> (i64, Option<String>) {
    session_timer::parse(raw)
}
#[pyfunction]
fn watchdog_delay(interval: f64) -> f64 {
    session_timer::watchdog_delay(interval)
}
#[pyfunction]
fn peer_allows_update(allow: Vec<String>) -> bool {
    session_timer::peer_allows_update(&allow)
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("T1", transaction::T1)?;
    m.add("T2", transaction::T2)?;
    m.add("TIMER_H", transaction::TIMER_H)?;
    m.add("PROCEEDING_MAX", transaction::PROCEEDING_MAX)?;
    m.add_function(wrap_pyfunction!(transaction_state, m)?)?;
    m.add_function(wrap_pyfunction!(expired, m)?)?;
    m.add_function(wrap_pyfunction!(branch, m)?)?;
    m.add_function(wrap_pyfunction!(cseq_method, m)?)?;
    m.add_function(wrap_pyfunction!(parse_session_expires, m)?)?;
    m.add_function(wrap_pyfunction!(watchdog_delay, m)?)?;
    m.add_function(wrap_pyfunction!(peer_allows_update, m)?)?;
    Ok(())
}
