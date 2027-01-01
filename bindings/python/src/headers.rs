use aiosipua::headers::{self, Address, Auth, Pairs, Params, SipUri, Via};
use pyo3::prelude::*;

type UriParts = (String, Option<String>, String, Option<i64>, Params, Pairs);
type AddressParts = (Option<String>, UriParts, Params);
type ViaParts = (String, String, String, Option<i64>, Params);

fn uri_fields(u: SipUri) -> UriParts {
    (u.scheme, u.user, u.host, u.port, u.params, u.headers)
}
fn uri((scheme, user, host, port, params, headers): UriParts) -> SipUri {
    SipUri {
        scheme,
        user,
        host,
        port,
        params,
        headers,
    }
}

#[pyfunction]
fn parse_params(s: &str) -> Params {
    headers::params(s)
}
#[pyfunction]
fn parse_uri(s: &str) -> UriParts {
    uri_fields(SipUri::parse(s))
}
#[pyfunction]
fn stringify_uri(fields: UriParts) -> String {
    uri(fields).to_string()
}
#[pyfunction]
fn parse_address(s: &str) -> AddressParts {
    let addr = Address::parse(s);
    (addr.display_name, uri_fields(addr.uri), addr.params)
}
#[pyfunction]
fn stringify_address(fields: AddressParts) -> String {
    let (display_name, u, params) = fields;
    Address {
        display_name,
        uri: uri(u),
        params,
    }
    .to_string()
}
#[pyfunction]
fn parse_via(s: &str) -> ViaParts {
    let via = Via::parse(s);
    (via.protocol, via.transport, via.host, via.port, via.params)
}
#[pyfunction]
fn stringify_via(fields: ViaParts) -> String {
    let (protocol, transport, host, port, params) = fields;
    Via {
        protocol,
        transport,
        host,
        port,
        params,
    }
    .to_string()
}
#[pyfunction]
fn parse_cseq(s: &str) -> (&str, &str) {
    headers::cseq(s)
}
#[pyfunction]
fn parse_auth(s: &str) -> (String, Pairs) {
    let auth = Auth::parse(s);
    (auth.scheme, auth.params)
}
#[pyfunction]
fn stringify_auth(scheme: String, params: Pairs, credentials: bool) -> String {
    Auth { scheme, params }.format(credentials)
}
#[pyfunction]
fn pretty(name: &str) -> String {
    aiosipua::wire::pretty(name)
}
#[pyfunction]
fn bracket(host: &str) -> String {
    headers::bracket(host)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_params, m)?)?;
    m.add_function(wrap_pyfunction!(parse_uri, m)?)?;
    m.add_function(wrap_pyfunction!(stringify_uri, m)?)?;
    m.add_function(wrap_pyfunction!(parse_address, m)?)?;
    m.add_function(wrap_pyfunction!(stringify_address, m)?)?;
    m.add_function(wrap_pyfunction!(parse_via, m)?)?;
    m.add_function(wrap_pyfunction!(stringify_via, m)?)?;
    m.add_function(wrap_pyfunction!(parse_cseq, m)?)?;
    m.add_function(wrap_pyfunction!(parse_auth, m)?)?;
    m.add_function(wrap_pyfunction!(stringify_auth, m)?)?;
    m.add_function(wrap_pyfunction!(pretty, m)?)?;
    m.add_function(wrap_pyfunction!(bracket, m)?)?;
    Ok(())
}
