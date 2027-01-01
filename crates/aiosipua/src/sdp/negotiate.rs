use super::{Codec, Connection, MediaDescription, Origin, SdpMessage};

#[derive(Clone, Debug)]
pub struct Session {
    pub address: String,
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Audio {
    pub port: i64,
    pub payloads: Vec<i64>,
    pub dtmf: i64,
    pub ptime: i64,
}

#[derive(Clone, Debug)]
pub struct Video {
    pub port: i64,
    pub encodings: Vec<String>,
}

#[derive(Debug)]
pub struct Negotiated {
    pub answer: SdpMessage,
    pub audio: Option<i64>,
    pub video: Option<i64>,
}

impl Audio {
    pub fn new(port: i64) -> Self {
        Self {
            port,
            payloads: vec![0, 8],
            dtmf: 101,
            ptime: 20,
        }
    }

    fn answer(&self, m: &MediaDescription) -> Result<(MediaDescription, i64), String> {
        let chosen = m
            .codecs
            .iter()
            .find(|c| self.payloads.contains(&c.payload_type))
            .ok_or_else(|| {
                format!(
                    "No matching codec found. Offered: {}, supported: {:?}",
                    offered(m),
                    self.payloads
                )
            })?;
        let mut c = chosen.clone();
        if c.encoding_name.is_empty() {
            let fixed = Codec::fixed(c.payload_type);
            if !fixed.encoding_name.is_empty() {
                c = fixed;
            }
        }
        c.fmtp = None;
        if c.clock_rate == 0 {
            c.clock_rate = 8000;
        }
        let dtmf = if m
            .codecs
            .iter()
            .any(|c| c.encoding_name.eq_ignore_ascii_case("telephone-event"))
        {
            self.dtmf
        } else {
            0
        };
        let ptime = m
            .values("ptime")
            .and_then(|p| p.first())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(self.ptime);
        let answer = stream("audio", self.port, &c, Some((ptime, dtmf)), Some(m));
        Ok((answer, c.payload_type))
    }
}

impl Video {
    pub fn new(port: i64) -> Self {
        Self {
            port,
            encodings: vec!["H264".into()],
        }
    }
    fn answer(&self, m: &MediaDescription) -> Result<(MediaDescription, i64), String> {
        let chosen = m
            .codecs
            .iter()
            .find(|c| {
                self.encodings
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(&c.encoding_name))
            })
            .ok_or_else(|| {
                format!(
                    "No matching video codec. Offered: {}, supported: {}",
                    offered(m),
                    names(self.encodings.iter().map(String::as_str))
                )
            })?;
        let mut c = chosen.clone();
        if c.clock_rate == 0 {
            c.clock_rate = 90000;
        }
        Ok((
            stream("video", self.port, &c, None, Some(m)),
            c.payload_type,
        ))
    }
}

fn names<'a>(values: impl Iterator<Item = &'a str>) -> String {
    format!(
        "[{}]",
        values
            .map(|s| format!("'{}'", s.escape_debug()))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
fn offered(m: &MediaDescription) -> String {
    let labels = m
        .codecs
        .iter()
        .map(|c| {
            if c.encoding_name.is_empty() {
                c.payload_type.to_string()
            } else {
                c.encoding_name.clone()
            }
        })
        .collect::<Vec<_>>();
    names(labels.iter().map(String::as_str))
}

fn stream(
    kind: &str,
    port: i64,
    codec: &Codec,
    audio: Option<(i64, i64)>,
    offer: Option<&MediaDescription>,
) -> MediaDescription {
    let mut m = MediaDescription::new(kind, port);
    let pt = codec.payload_type;
    m.formats.push(pt.to_string());
    let mut mappings = vec![format!("{pt} {}/{}", codec.encoding_name, codec.clock_rate)];
    let mut fmtp = codec
        .fmtp
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|v| format!("{pt} {v}"));
    m.codecs.push(Codec {
        channels: None,
        fmtp: codec.fmtp.clone().filter(|v| !v.is_empty()),
        ..codec.clone()
    });
    if let Some((_, dtmf)) = audio.filter(|(_, dtmf)| *dtmf > 0) {
        m.formats.push(dtmf.to_string());
        mappings.push(format!("{dtmf} telephone-event/8000"));
        fmtp = Some(format!("{dtmf} 0-16"));
        m.codecs.push(Codec {
            fmtp: Some("0-16".into()),
            ..Codec::new(dtmf, "telephone-event", 8000)
        });
    }
    m.attributes.push(("rtpmap".into(), mappings));
    if let Some(val) = fmtp {
        m.attributes.push(("fmtp".into(), vec![val]));
    }
    if let Some((ptime, _)) = audio {
        m.attributes.push(("ptime".into(), vec![ptime.to_string()]));
    }
    let direction = offer.map_or("sendrecv", |o| {
        m.proto.clone_from(&o.proto);
        match o.direction() {
            "sendonly" => "recvonly",
            "recvonly" => "sendonly",
            d => d,
        }
    });
    m.attributes.push((direction.into(), vec![]));
    m
}

impl Session {
    pub fn new(address: &str, id: &str) -> Self {
        Self {
            address: address.into(),
            id: id.into(),
            name: "-".into(),
        }
    }
    pub fn description(&self, media: Vec<MediaDescription>) -> SdpMessage {
        let network = Connection::new(&self.address);
        let origin = Origin {
            session_id: self.id.clone(),
            session_version: self.id.clone(),
            network: network.clone(),
            ..Origin::default()
        };
        SdpMessage {
            origin,
            connection: Some(network),
            session_name: self.name.clone(),
            media,
            ..SdpMessage::default()
        }
    }
    pub fn audio_offer(&self, port: i64, codec: &Codec, dtmf: i64, ptime: i64) -> SdpMessage {
        self.description(vec![stream(
            "audio",
            port,
            codec,
            Some((ptime, dtmf)),
            None,
        )])
    }
    pub fn video_offer(&self, port: i64, codec: &Codec) -> SdpMessage {
        self.description(vec![stream("video", port, codec, None, None)])
    }

    /// Preserve the positions of unsupported lines with port zero. In an AV
    /// call audio is required and video may be declined independently.
    pub fn negotiate(
        &self,
        offer: &SdpMessage,
        audio: Option<&Audio>,
        video: Option<&Video>,
    ) -> Result<Negotiated, String> {
        let mut media = offer
            .media
            .iter()
            .map(|m| MediaDescription {
                proto: m.proto.clone(),
                formats: m.formats.clone(),
                ..MediaDescription::new(&m.media, 0)
            })
            .collect::<Vec<_>>();
        let find = |kind: &str| {
            offer
                .media
                .iter()
                .enumerate()
                .find(|(_, m)| m.media == kind)
                .ok_or_else(|| format!("Offer contains no {kind} media"))
        };
        let mut audio_pt = None;
        let mut video_pt = None;
        if let Some(settings) = audio {
            let (i, m) = find("audio")?;
            let (answer, pt) = settings.answer(m)?;
            media[i] = answer;
            audio_pt = Some(pt);
        }
        if let Some(settings) = video {
            let result = find("video").and_then(|(i, m)| settings.answer(m).map(|v| (i, v)));
            match result {
                Ok((i, (answer, pt))) => {
                    media[i] = answer;
                    video_pt = Some(pt);
                }
                Err(e) if audio.is_none() => return Err(e),
                Err(_) => {}
            }
        }
        Ok(Negotiated {
            answer: self.description(media),
            audio: audio_pt,
            video: video_pt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn answer_preserves_m_lines_and_direction() {
        let s = Session::new("::1", "42");
        let offer=SdpMessage::parse("m=video 5002 RTP/AVP 96\na=rtpmap:96 VP9/90000\nm=audio 5000 RTP/AVP 8 0\na=sendonly\na=ptime:30\n").unwrap();
        let n = s
            .negotiate(&offer, Some(&Audio::new(6000)), Some(&Video::new(6002)))
            .unwrap();
        assert_eq!((n.audio, n.video), (Some(8), None));
        assert_eq!(n.answer.media[0].port, 0);
        let answer = SdpMessage::parse(&n.answer.to_string()).unwrap();
        assert_eq!(answer.rtp_address("audio"), Some(("::1", 6000)));
        assert_eq!(answer.media[1].direction(), "recvonly");
        assert_eq!(answer.media[1].values("ptime").unwrap()[0], "30");
        assert_eq!(answer.origin.network.addr_type, "IP6");
    }
}
