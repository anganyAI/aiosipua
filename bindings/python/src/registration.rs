use aiosipua::{
    dialog::via,
    registration::{self, Decision, Registration},
    wire::Headers,
};
use pyo3::{exceptions::PyValueError, prelude::*};
#[pyfunction]
fn registration_targets(aor: &str, host: &str, port: i64) -> (String, String) {
    registration::targets(aor, host, port)
}
#[pyfunction]
fn registration_request(
    binding: (String, String, String, String, String, i64),
    route: (&str, i64, &str),
    expires: i64,
) -> PyResult<(i64, Headers)> {
    let (aor, contact, registrar, call_id, tag, cseq) = binding;
    let mut reg = Registration {
        aor,
        contact,
        registrar,
        call_id,
        tag,
        cseq,
    };
    let msg = reg
        .request(&via(route.0, route.1, "UDP", route.2), expires)
        .map_err(PyValueError::new_err)?;
    Ok((reg.cseq, msg.headers))
}
#[pyfunction]
fn registration_decision(
    status: i64,
    can_authenticate: bool,
    requested: i64,
    retried: bool,
    minimum: &str,
) -> (&'static str, Option<i64>) {
    match registration::decide(status, can_authenticate, requested, retried, minimum) {
        Decision::Pending => ("pending", None),
        Decision::Success => ("success", None),
        Decision::Authenticate => ("authenticate", None),
        Decision::Retry(v) => ("retry", Some(v)),
        Decision::Fail => ("fail", None),
    }
}
#[pyfunction]
fn granted(contacts: Vec<String>, expires: Option<&str>, requested: i64) -> i64 {
    registration::granted(&contacts, expires, requested)
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(registration_targets, m)?)?;
    m.add_function(wrap_pyfunction!(registration_request, m)?)?;
    m.add_function(wrap_pyfunction!(registration_decision, m)?)?;
    m.add_function(wrap_pyfunction!(granted, m)?)?;
    Ok(())
}
