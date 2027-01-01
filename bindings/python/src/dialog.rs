use aiosipua::{
    dialog::{self, Dialog},
    wire::{Headers, Message, StartLine},
};
use pyo3::{exceptions::PyValueError, prelude::*};

type Fields = (
    String,
    String,
    String,
    String,
    String,
    String,
    Vec<String>,
    i64,
    i64,
);
type Route = (String, i64, String, String);
type Request = (String, Headers);

fn dialog(
    (
        call_id,
        local_tag,
        remote_tag,
        local_uri,
        remote_uri,
        remote_target,
        route_set,
        local_cseq,
        remote_cseq,
    ): Fields,
) -> Dialog {
    Dialog {
        call_id,
        local_tag,
        remote_tag,
        local_uri,
        remote_uri,
        remote_target,
        route_set,
        local_cseq,
        remote_cseq,
        ..Dialog::default()
    }
}
fn fields(d: Dialog) -> Fields {
    (
        d.call_id,
        d.local_tag,
        d.remote_tag,
        d.local_uri,
        d.remote_uri,
        d.remote_target,
        d.route_set,
        d.local_cseq,
        d.remote_cseq,
    )
}
fn received((uri, headers): Request) -> Message {
    Message {
        start: StartLine::Request {
            method: String::new(),
            uri,
        },
        headers,
        body: vec![],
    }
}
fn request(message: Message) -> PyResult<Request> {
    let StartLine::Request { uri, .. } = message.start else {
        return Err(PyValueError::new_err("Expected a request"));
    };
    Ok((uri, message.headers))
}

#[pyfunction]
fn incoming_dialog(
    req: Request,
    tag: Option<String>,
    uri: Option<String>,
    fallback: String,
) -> PyResult<Fields> {
    Dialog::incoming(&received(req), tag, uri, || fallback)
        .map(fields)
        .map_err(PyValueError::new_err)
}
#[pyfunction]
fn dialog_request(
    data: Fields,
    method: &str,
    route: Route,
    initial: bool,
    ack: Option<i64>,
) -> PyResult<(i64, Request)> {
    let mut d = dialog(data);
    let via = dialog::via(&route.0, route.1, &route.2, &route.3);
    let msg = if let Some(seq) = ack {
        d.ack(&via, seq)
    } else if initial {
        d.invite(&via).map_err(PyValueError::new_err)?
    } else {
        d.request(method, &via).map_err(PyValueError::new_err)?
    };
    Ok((d.local_cseq, request(msg)?))
}
#[pyfunction]
fn dialog_response(
    data: Fields,
    req: Request,
    status: i64,
    reason: &str,
    contact: Option<&str>,
) -> (String, Headers) {
    let msg = dialog(data).response(&received(req), status, reason, contact);
    (
        if reason.is_empty() {
            dialog::default_reason(status)
        } else {
            reason
        }
        .into(),
        msg.headers,
    )
}
#[pyfunction]
fn dialog_matches(data: Fields, req: Request) -> bool {
    dialog(data).tags_match(&received(req))
}
#[pyfunction]
fn remote_cseq_valid(previous: i64, candidate: i64) -> bool {
    Dialog {
        remote_cseq: previous,
        ..Dialog::default()
    }
    .accept_sequence(candidate)
}
#[pyfunction]
fn cancel(req: Request) -> PyResult<Request> {
    request(dialog::cancel(&received(req)).map_err(PyValueError::new_err)?)
}
#[pyfunction]
fn default_reason(status: i64) -> &'static str {
    dialog::default_reason(status)
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(incoming_dialog, m)?)?;
    m.add_function(wrap_pyfunction!(dialog_request, m)?)?;
    m.add_function(wrap_pyfunction!(dialog_response, m)?)?;
    m.add_function(wrap_pyfunction!(dialog_matches, m)?)?;
    m.add_function(wrap_pyfunction!(remote_cseq_valid, m)?)?;
    m.add_function(wrap_pyfunction!(cancel, m)?)?;
    m.add_function(wrap_pyfunction!(default_reason, m)?)?;
    Ok(())
}
