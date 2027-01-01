//! Wire format shared by UDP datagrams and delimited messages on a stream.
pub const MAX_HEADERS: usize = 256;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const REQUIRED: [&str; 5] = ["via", "from", "to", "call-id", "cseq"];

pub const COMPACT: [(&str, &str); 10] = [
    ("i", "call-id"),
    ("m", "contact"),
    ("e", "content-encoding"),
    ("l", "content-length"),
    ("c", "content-type"),
    ("f", "from"),
    ("s", "subject"),
    ("k", "supported"),
    ("t", "to"),
    ("v", "via"),
];
pub const MULTI: [&str; 14] = [
    "via",
    "contact",
    "route",
    "record-route",
    "path",
    "allow",
    "supported",
    "require",
    "proxy-require",
    "unsupported",
    "accept",
    "accept-encoding",
    "accept-language",
    "warning",
];

pub fn expand(name: &str) -> &str {
    if name.len() != 1 {
        return name;
    }
    COMPACT
        .iter()
        .find(|(short, _)| short.eq_ignore_ascii_case(name))
        .map_or(name, |(_, long)| *long)
}
pub fn pretty(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "call-id" => "Call-ID".into(),
        "cseq" => "CSeq".into(),
        "mime-version" => "MIME-Version".into(),
        "www-authenticate" => "WWW-Authenticate".into(),
        _ => name
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                chars.next().map_or_else(String::new, |first| {
                    first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()
                })
            })
            .collect::<Vec<_>>()
            .join("-"),
    }
}

fn multi(name: &str) -> bool {
    MULTI.iter().any(|key| key.eq_ignore_ascii_case(name))
}

/// Split list-valued headers outside display names and angle-bracket URIs.
pub(crate) fn split_list(value: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0usize;
    value
        .split(move |ch| {
            if escaped {
                escaped = false;
                return false;
            }
            match ch {
                '\\' if quoted => escaped = true,
                '"' if depth == 0 => quoted = !quoted,
                '<' if !quoted => depth += 1,
                '>' if !quoted => depth = depth.saturating_sub(1),
                ',' if !quoted && depth == 0 => return true,
                _ => (),
            }
            false
        })
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    Request { method: String, uri: String },
    Response { status: i64, reason: String },
}

fn token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    let (t, rest) = s.split_at(s.find(char::is_whitespace).unwrap_or(s.len()));
    (t, rest.trim_start())
}

impl StartLine {
    pub fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim();
        if line.is_empty() {
            return Err("Missing start line".into());
        }
        let (first, rest) = token(line);
        let (second, tail) = token(rest);
        if first.starts_with("SIP/") {
            let status = if second.is_empty() {
                0
            } else {
                second.parse().map_err(|_| "Invalid SIP response code")?
            };
            Ok(Self::Response {
                status,
                reason: tail.into(),
            })
        } else if tail.is_empty() {
            Err(format!("Malformed request line: {line:?}"))
        } else {
            Ok(Self::Request {
                method: first.into(),
                uri: second.into(),
            })
        }
    }
}

impl std::fmt::Display for StartLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request { method, uri } => write!(f, "{method} {uri} SIP/2.0"),
            Self::Response { status, reason } => write!(f, "SIP/2.0 {status} {reason}"),
        }
    }
}

pub type Headers = Vec<(String, String)>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub start: StartLine,
    pub headers: Headers,
    pub body: Vec<u8>,
}

fn split_body(data: &[u8]) -> (&[u8], &[u8]) {
    for sep in [b"\r\n\r\n".as_slice(), b"\n\n"] {
        if let Some(index) = data.windows(sep.len()).position(|w| w == sep) {
            return (&data[..index], &data[index + sep.len()..]);
        }
    }
    (data, &[])
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Headers, String> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if line.starts_with([' ', '\t']) {
            if let Some(prev) = unfolded.last_mut() {
                prev.push(' ');
                prev.push_str(line.trim());
                continue;
            }
        }
        unfolded.push(line.to_owned());
        if unfolded.len() > MAX_HEADERS {
            return Err(format!(
                "Too many headers ({} > {MAX_HEADERS})",
                unfolded.len()
            ));
        }
    }
    let mut headers = Vec::new();
    for line in unfolded {
        let Some((name, v)) = line.split_once(':') else {
            continue;
        };
        let name = expand(name.trim());
        if multi(name) {
            headers.extend(split_list(v).map(|val| (name.into(), val.into())));
        } else {
            headers.push((name.into(), v.trim().into()));
        }
    }
    Ok(headers)
}

impl Message {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        Self::parse_with_length(data).map(|(message, _)| message)
    }

    /// Also return the received body size before applying Content-Length.
    pub fn parse_with_length(data: &[u8]) -> Result<(Self, usize), String> {
        let (headers, body) = split_body(data);
        let text = String::from_utf8_lossy(headers)
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        let mut lines = text.split('\n');
        let start = StartLine::parse(lines.next().unwrap_or_default())?;
        let headers = parse_headers(lines)?;
        let len = length(&headers).unwrap_or(body.len()).min(body.len());
        Ok((
            Self {
                start,
                headers,
                body: body[..len].to_vec(),
            },
            body.len(),
        ))
    }

    pub fn first(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| expand(k).eq_ignore_ascii_case(expand(name)))
            .map(|(_, v)| v.as_str())
    }

    pub fn missing_required(&self) -> Vec<&'static str> {
        REQUIRED
            .into_iter()
            .filter(|k| self.first(k).is_none())
            .collect()
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        encode(&self.start.to_string(), &self.headers, &self.body)
    }
}

pub fn length(headers: &Headers) -> Option<usize> {
    headers
        .iter()
        .find(|(k, _)| expand(k).eq_ignore_ascii_case("content-length"))
        .and_then(|(_, val)| val.trim().parse().ok())
}

pub fn encode(start: &str, headers: &Headers, body: &[u8]) -> Result<Vec<u8>, String> {
    if start.contains(['\r', '\n']) {
        return Err("SIP start line contains line breaks".into());
    }
    let mut data = start.as_bytes().to_vec();
    data.extend_from_slice(b"\r\n");
    let len = body.len().to_string();
    let mut emitted = false;
    for (name, value) in headers {
        if name.contains(['\r', '\n', ':']) {
            return Err(format!("Invalid header name: {name:?}"));
        }
        if value.contains(['\r', '\n']) {
            return Err(format!("Header value for {name} contains line breaks"));
        }
        let is_len = expand(name).eq_ignore_ascii_case("content-length");
        if is_len && emitted {
            continue;
        }
        emitted |= is_len;
        let key = if is_len {
            "Content-Length".into()
        } else {
            pretty(name)
        };
        let val = if is_len { &len } else { value };
        data.extend_from_slice(format!("{key}: {val}\r\n").as_bytes());
    }
    if !emitted {
        data.extend_from_slice(format!("Content-Length: {len}\r\n").as_bytes());
    }
    data.extend_from_slice(b"\r\n");
    data.extend_from_slice(body);
    Ok(data)
}

/// The stream transport must be able to find the next message unambiguously.
pub fn stream_length(header: &[u8]) -> Result<usize, String> {
    if header.len() > MAX_HEADER_BYTES {
        return Err("SIP headers too large".into());
    }
    let text = String::from_utf8_lossy(header);
    let headers = parse_headers(text.lines().skip(1))?;
    let mut declared = None;
    for (_, v) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let n = v.parse::<usize>().map_err(|_| "Invalid Content-Length")?;
        if n > MAX_BODY_BYTES {
            return Err("SIP body too large".into());
        }
        if declared.is_some_and(|old| old != n) {
            return Err("Conflicting Content-Length headers".into());
        }
        declared = Some(n);
    }
    Ok(declared.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_headers_binary_body_and_quoted_commas() {
        let msg = Message::parse(
            b"INVITE sip:b SIP/2.0\r\nm: \"a,b\" <sip:a>,\r\n <sip:c>\r\nl: 2\r\n\r\n\xff\x00x",
        )
        .unwrap();
        assert_eq!(msg.headers.len(), 3);
        assert_eq!(msg.body, [255, 0]);
        assert_eq!(msg.first("Contact"), Some("\"a,b\" <sip:a>"));
        assert_eq!(
            Message::parse(&msg.encode().unwrap()).unwrap().body,
            msg.body
        );
    }
    #[test]
    fn stream_boundaries() {
        assert_eq!(stream_length(b"INFO sip:a SIP/2.0\r\nl : 3\r\n\r\n"), Ok(3));
        assert!(stream_length(b"INFO sip:a SIP/2.0\r\nl: 1\r\nContent-Length: 4\r\n\r\n").is_err());
    }
}
