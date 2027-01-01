//! SDP session descriptions and codec negotiation.
mod codec;
mod negotiate;
pub use negotiate::{Audio, Negotiated, Session, Video};

pub type Attributes = Vec<(String, Vec<String>)>;
pub type Bandwidths = Vec<(String, i64)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub net_type: String,
    pub addr_type: String,
    pub address: String,
}

impl Connection {
    pub fn new(address: &str) -> Self {
        Self {
            net_type: "IN".into(),
            addr_type: if address.contains(':') { "IP6" } else { "IP4" }.into(),
            address: address.into(),
        }
    }
}
impl Default for Connection {
    fn default() -> Self {
        Self::new("0.0.0.0")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub username: String,
    pub session_id: String,
    pub session_version: String,
    pub network: Connection,
}
impl Default for Origin {
    fn default() -> Self {
        Self {
            username: "-".into(),
            session_id: "0".into(),
            session_version: "0".into(),
            network: Connection::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Codec {
    pub payload_type: i64,
    pub encoding_name: String,
    pub clock_rate: i64,
    pub channels: Option<i64>,
    pub fmtp: Option<String>,
}

impl Codec {
    pub fn new(pt: i64, name: &str, rate: i64) -> Self {
        Self {
            payload_type: pt,
            encoding_name: name.into(),
            clock_rate: rate,
            ..Self::default()
        }
    }
    fn fixed(pt: i64) -> Self {
        let name = match pt {
            0 => "PCMU",
            3 => "GSM",
            4 => "G723",
            8 => "PCMA",
            9 => "G722",
            18 => "G729",
            _ => {
                return Self {
                    payload_type: pt,
                    ..Self::default()
                }
            }
        };
        Self {
            channels: Some(1),
            ..Self::new(pt, name, 8000)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDescription {
    pub media: String,
    pub port: i64,
    pub proto: String,
    pub formats: Vec<String>,
    pub connection: Option<Connection>,
    pub bandwidths: Bandwidths,
    pub attributes: Attributes,
    pub codecs: Vec<Codec>,
}

impl MediaDescription {
    pub fn new(media: &str, port: i64) -> Self {
        Self {
            media: media.into(),
            port,
            proto: "RTP/AVP".into(),
            formats: vec![],
            connection: None,
            bandwidths: vec![],
            attributes: vec![],
            codecs: vec![],
        }
    }
    pub fn values(&self, key: &str) -> Option<&[String]> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, vs)| vs.as_slice())
    }
    pub fn direction(&self) -> &'static str {
        ["sendrecv", "sendonly", "recvonly", "inactive"]
            .into_iter()
            .find(|d| self.values(d).is_some())
            .unwrap_or("sendrecv")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMessage {
    pub version: i64,
    pub origin: Origin,
    pub session_name: String,
    pub connection: Option<Connection>,
    pub bandwidths: Bandwidths,
    pub timing: (i64, i64),
    pub attributes: Attributes,
    pub media: Vec<MediaDescription>,
}
impl Default for SdpMessage {
    fn default() -> Self {
        Self {
            version: 0,
            origin: Origin::default(),
            session_name: " ".into(),
            connection: None,
            bandwidths: vec![],
            timing: (0, 0),
            attributes: vec![],
            media: vec![],
        }
    }
}
impl SdpMessage {
    pub fn media(&self, kind: &str) -> Option<&MediaDescription> {
        self.media.iter().find(|m| m.media == kind)
    }
    pub fn rtp_address(&self, kind: &str) -> Option<(&str, i64)> {
        let m = self.media(kind)?;
        let conn = m.connection.as_ref().or(self.connection.as_ref())?;
        Some((&conn.address, m.port))
    }
}
