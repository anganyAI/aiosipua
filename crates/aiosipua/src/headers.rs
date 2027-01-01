//! Structured SIP headers. Keep parameter order for wire round trips.
use std::fmt::{self, Display, Formatter};

pub type Params = Vec<(String, Option<String>)>;
pub type Pairs = Vec<(String, String)>;

pub fn params(s: &str) -> Params {
    s.split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|part| {
            let (key, val) = part
                .split_once('=')
                .map_or((part, None), |(k, v)| (k.trim(), Some(v.trim().to_owned())));
            (key.to_lowercase(), val)
        })
        .collect()
}

pub fn param<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, value)| value.as_deref())
}

fn write_params(params: &Params, f: &mut Formatter<'_>) -> fmt::Result {
    for (name, value) in params {
        write!(f, ";{name}")?;
        if let Some(val) = value {
            write!(f, "={val}")?;
        }
    }
    Ok(())
}

pub fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn host_port(s: &str) -> (String, Option<i64>) {
    let (host, port) = if s.starts_with('[') {
        let Some(end) = s.find(']') else {
            return (s.into(), None);
        };
        (&s[..=end], s[end + 1..].strip_prefix(':'))
    } else {
        s.rsplit_once(':').map_or((s, None), |(h, p)| (h, Some(p)))
    };
    match port {
        None => (host.into(), None),
        Some(p) => p
            .trim()
            .parse()
            .map_or((s.into(), None), |port| (host.into(), Some(port))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipUri {
    pub scheme: String,
    pub user: Option<String>,
    pub host: String,
    pub port: Option<i64>,
    pub params: Params,
    pub headers: Pairs,
}

impl SipUri {
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let (scheme, rest) = s
            .split_once(':')
            .filter(|(scheme, _)| {
                scheme.eq_ignore_ascii_case("sip") || scheme.eq_ignore_ascii_case("sips")
            })
            .unwrap_or(("sip", s));
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let headers = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let (base, opts) = rest.split_once(';').unwrap_or((rest, ""));
        let (user, authority) = base
            .split_once('@')
            .map_or((None, base), |(u, h)| (Some(u.into()), h));
        let (host, port) = host_port(authority);
        Self {
            scheme: scheme.to_ascii_lowercase(),
            user,
            host,
            port,
            params: params(opts),
            headers,
        }
    }
}
impl Display for SipUri {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.scheme)?;
        if let Some(user) = &self.user {
            write!(f, "{user}@")?
        }
        f.write_str(&bracket(&self.host))?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?
        }
        write_params(&self.params, f)?;
        for (i, (k, v)) in self.headers.iter().enumerate() {
            write!(f, "{}{k}={v}", if i == 0 { '?' } else { '&' })?
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub display_name: Option<String>,
    pub uri: SipUri,
    pub params: Params,
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
}

impl Address {
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        if let Some((name, rest)) = s.split_once('<') {
            if let Some((uri, after)) = rest.split_once('>') {
                let name = unquote(name.trim());
                let opts = after.trim().strip_prefix(';').unwrap_or_default();
                return Self {
                    display_name: (!name.is_empty()).then(|| name.to_string()),
                    uri: SipUri::parse(uri),
                    params: params(opts),
                };
            }
        }
        // Bare addr-spec shares semicolons with address parameters. Extract
        // tags before the URI parser consumes the query as a header value.
        let mut parts = s.split(';');
        let mut uri = parts.next().unwrap_or_default().to_owned();
        let mut tags = Vec::new();
        for part in parts {
            let key = part.split_once('=').map_or(part, |(k, _)| k);
            if key.trim().eq_ignore_ascii_case("tag") {
                tags.extend(params(part));
            } else {
                uri.push(';');
                uri.push_str(part);
            }
        }
        Self {
            display_name: None,
            uri: SipUri::parse(&uri),
            params: tags,
        }
    }
    pub fn tag(&self) -> Option<&str> {
        param(&self.params, "tag")
    }
}

impl Display for Address {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.display_name.as_ref().filter(|v| !v.is_empty()) {
            write!(f, "\"{name}\" ")?
        }
        write!(f, "<{}>", self.uri)?;
        write_params(&self.params, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    pub protocol: String,
    pub transport: String,
    pub host: String,
    pub port: Option<i64>,
    pub params: Params,
}

impl Via {
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let (proto, addr) = s.split_once(' ').unwrap_or((s, ""));
        let mut parts = proto.split('/');
        let (protocol, transport, rest) = match (parts.next(), parts.next(), parts.next()) {
            (Some(name), Some(version), Some(t)) => {
                (format!("{name}/{version}"), t.to_uppercase(), addr.trim())
            }
            _ => ("SIP/2.0".into(), "UDP".into(), s),
        };
        let (sent_by, opts) = rest.split_once(';').unwrap_or((rest, ""));
        let (host, port) = host_port(sent_by.trim());
        Self {
            protocol,
            transport,
            host,
            port,
            params: params(opts),
        }
    }
    pub fn branch(&self) -> Option<&str> {
        param(&self.params, "branch")
    }
}
impl Display for Via {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{} {}",
            self.protocol,
            self.transport,
            bracket(&self.host)
        )?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?
        }
        write_params(&self.params, f)
    }
}

/// Retain the raw sequence number for diagnostics even on oversized fields.
pub fn cseq(s: &str) -> (&str, &str) {
    s.trim()
        .split_once(char::is_whitespace)
        .map_or(("0", ""), |(seq, method)| (seq, method.trim_start()))
}

#[derive(Clone, PartialEq, Eq)]
pub struct Auth {
    pub scheme: String,
    pub params: Pairs,
}

impl Auth {
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let (scheme, items) = s.split_once(' ').unwrap_or((s, ""));
        let params = crate::wire::split_list(items)
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| (k.trim().into(), unquote(v.trim()).into()))
            .collect();
        Self {
            scheme: scheme.into(),
            params,
        }
    }

    pub fn format(&self, credentials: bool) -> String {
        let items = self
            .params
            .iter()
            .map(|(k, v)| {
                let key = k.to_ascii_lowercase();
                if matches!(key.as_str(), "algorithm" | "nc" | "stale")
                    || (credentials && key == "qop")
                {
                    format!("{k}={v}")
                } else {
                    format!("{k}=\"{v}\"")
                }
            })
            .collect::<Vec<_>>();
        format!("{} {}", self.scheme, items.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip() {
        let a = Address::parse("\"User, A\" <sips:a@[::1]:5061;transport=tcp?x=1>;tag=1");
        assert_eq!(a.tag(), Some("1"));
        assert_eq!(Address::parse(&a.to_string()), a);
        let via = Via::parse("SIP/2.0/UDP [::1];branch=abc;rport");
        assert_eq!(via.branch(), Some("abc"));
        assert_eq!(Via::parse(&via.to_string()), via);
    }
}
