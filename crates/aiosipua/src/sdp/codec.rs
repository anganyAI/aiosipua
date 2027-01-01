use super::{Attributes, Bandwidths, Codec, Connection, MediaDescription, Origin, SdpMessage};
use std::{
    collections::HashMap,
    fmt::{self, Display, Formatter},
};

fn number(value: &str) -> Result<i64, String> {
    value
        .trim()
        .parse()
        .map_err(|_| "Invalid SDP integer".into())
}
fn connection(fields: &[&str]) -> Connection {
    match fields {
        [net, ty, addr, ..] => Connection {
            net_type: (*net).into(),
            addr_type: (*ty).into(),
            address: (*addr).into(),
        },
        _ => Connection::default(),
    }
}
fn origin(value: &str) -> Origin {
    let fields = value.split_whitespace().collect::<Vec<_>>();
    match fields.as_slice() {
        [user, id, ver, net @ ..] if net.len() >= 3 => Origin {
            username: (*user).into(),
            session_id: (*id).into(),
            session_version: (*ver).into(),
            network: connection(net),
        },
        _ => Origin::default(),
    }
}
fn media(value: &str) -> Result<MediaDescription, String> {
    let mut parts = value.split_whitespace();
    let (Some(kind), Some(port), Some(proto)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(MediaDescription::new("", 0));
    };
    Ok(MediaDescription {
        proto: proto.into(),
        formats: parts.map(String::from).collect(),
        ..MediaDescription::new(kind, number(port)?)
    })
}

impl MediaDescription {
    pub fn extract_codecs(&self) -> Result<Vec<Codec>, String> {
        let mut mappings = HashMap::new();
        for item in self.values("rtpmap").unwrap_or_default() {
            let Some((pt, val)) = item.split_once(' ') else {
                continue;
            };
            let mut parts = val.split('/');
            let pt = number(pt)?;
            let name = parts.next().unwrap_or_default();
            let rate = parts.next().map(number).transpose()?.unwrap_or_default();
            let channels = parts.next().map(number).transpose()?;
            mappings.insert(
                pt,
                Codec {
                    channels,
                    ..Codec::new(pt, name, rate)
                },
            );
        }
        for item in self.values("fmtp").unwrap_or_default() {
            let Some((pt, val)) = item.split_once(' ') else {
                continue;
            };
            if let Some(c) = mappings.get_mut(&number(pt)?) {
                c.fmtp = Some(val.into());
            }
        }
        // Repeated format numbers must not amplify one large remote fmtp indefinitely.
        let mut budget = crate::wire::MAX_BODY_BYTES;
        let mut out = vec![];
        for pt in self.formats.iter().filter_map(|s| s.parse::<i64>().ok()) {
            if let Some(c) = mappings.get(&pt) {
                budget = budget
                    .checked_sub(c.encoding_name.len() + c.fmtp.as_ref().map_or(0, String::len))
                    .ok_or("SDP codec data too large")?;
                out.push(c.clone())
            } else {
                out.push(Codec::fixed(pt))
            }
        }
        Ok(out)
    }
}

fn add_attribute(attrs: &mut Attributes, indices: &mut HashMap<String, usize>, value: &str) {
    let (key, val) = value
        .split_once(':')
        .map_or((value, None), |(k, v)| (k, Some(v)));
    let i = indices.entry(key.into()).or_insert_with(|| {
        attrs.push((key.into(), Vec::new()));
        attrs.len() - 1
    });
    if let Some(val) = val {
        attrs[*i].1.push(val.into());
    }
}

impl SdpMessage {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut s = Self::default();
        let mut indices = HashMap::new();
        for line in text.lines().map(str::trim) {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key == "m" {
                s.media.push(media(value)?);
                indices.clear();
                continue;
            }
            let session = s.media.is_empty();
            let (conn, bw, attrs) = match s.media.last_mut() {
                None => (&mut s.connection, &mut s.bandwidths, &mut s.attributes),
                Some(m) => (&mut m.connection, &mut m.bandwidths, &mut m.attributes),
            };
            match key {
                "v" if session => s.version = number(value)?,
                "o" if session => s.origin = origin(value),
                "s" if session => {
                    s.session_name = if value.is_empty() { " " } else { value }.into()
                }
                "t" if session => {
                    let mut parts = value.split_whitespace();
                    s.timing = match (parts.next(), parts.next()) {
                        (Some(a), Some(b)) => (number(a)?, number(b)?),
                        _ => (0, 0),
                    }
                }
                "c" => *conn = Some(connection(&value.split_whitespace().collect::<Vec<_>>())),
                "b" => bw.push(match value.split_once(':') {
                    Some((k, v)) => (k.into(), number(v)?),
                    None => ("AS".into(), 0),
                }),
                "a" => add_attribute(attrs, &mut indices, value),
                _ => {}
            }
        }
        for m in &mut s.media {
            m.codecs = m.extract_codecs()?;
        }
        Ok(s)
    }
}

impl Display for Connection {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.net_type, self.addr_type, self.address)
    }
}
fn network(f: &mut Formatter<'_>, conn: &Option<Connection>, bw: &Bandwidths) -> fmt::Result {
    if let Some(c) = conn {
        write!(f, "c={c}\r\n")?;
    }
    for (k, v) in bw {
        write!(f, "b={k}:{v}\r\n")?;
    }
    Ok(())
}
fn attributes(f: &mut Formatter<'_>, attrs: &Attributes) -> fmt::Result {
    for (key, values) in attrs {
        if values.is_empty() {
            write!(f, "a={key}\r\n")?;
        }
        for v in values {
            write!(f, "a={key}:{v}\r\n")?;
        }
    }
    Ok(())
}
impl Display for SdpMessage {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let o = &self.origin;
        write!(
            f,
            "v={}\r\no={} {} {} {}\r\ns={}\r\n",
            self.version, o.username, o.session_id, o.session_version, o.network, self.session_name
        )?;
        network(f, &self.connection, &self.bandwidths)?;
        write!(f, "t={} {}\r\n", self.timing.0, self.timing.1)?;
        attributes(f, &self.attributes)?;
        for m in &self.media {
            write!(
                f,
                "m={} {} {} {}\r\n",
                m.media,
                m.port,
                m.proto,
                m.formats.join(" ")
            )?;
            network(f, &m.connection, &m.bandwidths)?;
            attributes(f, &m.attributes)?;
        }
        Ok(())
    }
}
