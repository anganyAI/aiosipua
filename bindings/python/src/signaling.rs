use aiosipua::{
    headers::Via,
    routing, session_timer,
    signaling::{self, InviteAction},
};
use pyo3::prelude::*;

#[pyfunction]
fn stamp_via(raw: &str, host: &str, port: i64) -> Option<String> {
    routing::stamped(raw, host, port)
}
#[pyfunction]
fn destination(raw: &str) -> (String, i64) {
    let via = Via::parse(raw);
    let (host, port) = via.destination();
    (host.into(), port)
}
#[pyfunction]
fn invite_action(
    status: i64,
    auth_available: bool,
    requested: Option<i64>,
    minimum: &str,
) -> (&'static str, Option<i64>) {
    match signaling::invite_action(status, auth_available, requested, minimum) {
        InviteAction::Ignore => ("ignore", None),
        InviteAction::Trying => ("trying", None),
        InviteAction::Ringing => ("ringing", None),
        InviteAction::Answer => ("answer", None),
        InviteAction::RetryInterval(v) => ("retry", Some(v)),
        InviteAction::Authenticate => ("authenticate", None),
        InviteAction::Reject => ("reject", None),
    }
}
#[pyfunction]
fn session_agreement(
    raw: &str,
    default: i64,
    minimum: i64,
    allow: Vec<String>,
) -> Option<(i64, bool)> {
    session_timer::negotiate(raw, default, minimum, &allow)
        .ok()
        .map(|a| (a.interval, a.uas_refreshes))
}
#[pyfunction]
fn session_header(interval: i64, uas_refreshes: bool) -> String {
    session_timer::Agreement {
        interval,
        uas_refreshes,
    }
    .header()
}
#[pyfunction]
fn prack(rseq: &str, last: i64, invite_seq: i64) -> Option<(i64, String)> {
    signaling::prack(rseq, last, invite_seq)
}
#[pyfunction]
fn acknowledged(rack: &str, pending: Option<i64>) -> bool {
    signaling::acknowledged(rack, pending)
}
#[pyfunction]
fn sipfrag(text: &str) -> (i64, String) {
    signaling::sipfrag(text)
}
#[pyfunction]
fn transfer_status(status: i64, reason: &str, done: Option<bool>) -> (&'static str, String) {
    signaling::transfer_status(status, reason, done)
}
#[pyclass(module = "aiosipua._native")]
struct Retransmit(signaling::Retransmit);
#[pymethods]
impl Retransmit {
    #[new]
    fn new(interval: f64, cap: f64, timeout: f64) -> Self {
        Self(signaling::Retransmit::new(interval, cap, timeout))
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self) -> Option<f64> {
        self.0.next()
    }
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(stamp_via, m)?)?;
    m.add_function(wrap_pyfunction!(destination, m)?)?;
    m.add_function(wrap_pyfunction!(invite_action, m)?)?;
    m.add_function(wrap_pyfunction!(session_agreement, m)?)?;
    m.add_function(wrap_pyfunction!(session_header, m)?)?;
    m.add_function(wrap_pyfunction!(prack, m)?)?;
    m.add_function(wrap_pyfunction!(acknowledged, m)?)?;
    m.add_function(wrap_pyfunction!(sipfrag, m)?)?;
    m.add_function(wrap_pyfunction!(transfer_status, m)?)?;
    m.add_class::<Retransmit>()?;
    Ok(())
}
