use aiosipua::sdp::{
    Attributes, Audio, Bandwidths, Codec, Connection, MediaDescription, Origin, SdpMessage,
    Session, Video,
};
use pyo3::{exceptions::PyValueError, prelude::*};

type Net = (String, String, String);
type Encoding = (i64, String, i64, Option<i64>, Option<String>);
type Source = (String, String, String, Net);
type Media = (
    String,
    i64,
    String,
    Vec<String>,
    Option<Net>,
    Bandwidths,
    Attributes,
    Vec<Encoding>,
);
type Sdp = (
    i64,
    Source,
    String,
    Option<Net>,
    Bandwidths,
    (i64, i64),
    Attributes,
    Vec<Media>,
);
type AudioOptions = (i64, Vec<i64>, i64, i64);
type VideoOptions = (i64, Vec<String>);
type Answer = (Sdp, Option<i64>, Option<i64>);

fn net(c: Connection) -> Net {
    (c.net_type, c.addr_type, c.address)
}
fn connection((net_type, addr_type, address): Net) -> Connection {
    Connection {
        net_type,
        addr_type,
        address,
    }
}
fn codec((payload_type, encoding_name, clock_rate, channels, fmtp): Encoding) -> Codec {
    Codec {
        payload_type,
        encoding_name,
        clock_rate,
        channels,
        fmtp,
    }
}
fn encoding(c: Codec) -> Encoding {
    (
        c.payload_type,
        c.encoding_name,
        c.clock_rate,
        c.channels,
        c.fmtp,
    )
}
fn fields(s: SdpMessage) -> Sdp {
    let o = s.origin;
    let media = s
        .media
        .into_iter()
        .map(|m| {
            (
                m.media,
                m.port,
                m.proto,
                m.formats,
                m.connection.map(net),
                m.bandwidths,
                m.attributes,
                m.codecs.into_iter().map(encoding).collect(),
            )
        })
        .collect();
    (
        s.version,
        (o.username, o.session_id, o.session_version, net(o.network)),
        s.session_name,
        s.connection.map(net),
        s.bandwidths,
        s.timing,
        s.attributes,
        media,
    )
}
fn message(s: Sdp) -> SdpMessage {
    let (
        version,
        (username, session_id, session_version, origin),
        session_name,
        conn,
        bandwidths,
        timing,
        attributes,
        tracks,
    ) = s;
    let media = tracks
        .into_iter()
        .map(
            |(media, port, proto, formats, addr, bandwidths, attributes, codecs)| {
                MediaDescription {
                    media,
                    port,
                    proto,
                    formats,
                    connection: addr.map(connection),
                    bandwidths,
                    attributes,
                    codecs: codecs.into_iter().map(codec).collect(),
                }
            },
        )
        .collect();
    SdpMessage {
        version,
        origin: Origin {
            username,
            session_id,
            session_version,
            network: connection(origin),
        },
        session_name,
        connection: conn.map(connection),
        bandwidths,
        timing,
        attributes,
        media,
    }
}
#[pyfunction]
fn parse_sdp(text: &str) -> PyResult<Sdp> {
    SdpMessage::parse(text)
        .map(fields)
        .map_err(PyValueError::new_err)
}
#[pyfunction]
fn serialize_sdp(s: Sdp) -> String {
    message(s).to_string()
}
#[pyfunction]
fn build_sdp(
    address: &str,
    session_id: &str,
    port: i64,
    encoding: Encoding,
    audio: Option<(i64, i64)>,
) -> Sdp {
    let session = Session::new(address, session_id);
    let c = codec(encoding);
    fields(match audio {
        Some((dtmf, ptime)) => session.audio_offer(port, &c, dtmf, ptime),
        None => session.video_offer(port, &c),
    })
}
#[pyfunction]
fn negotiate_sdp(
    offer: Sdp,
    address: String,
    session_id: String,
    name: String,
    audio: Option<AudioOptions>,
    video: Option<VideoOptions>,
) -> PyResult<Answer> {
    let audio = audio.map(|(port, payloads, dtmf, ptime)| Audio {
        port,
        payloads,
        dtmf,
        ptime,
    });
    let video = video.map(|(port, encodings)| Video { port, encodings });
    let n = Session {
        address,
        id: session_id,
        name,
    }
    .negotiate(&message(offer), audio.as_ref(), video.as_ref())
    .map_err(PyValueError::new_err)?;
    Ok((fields(n.answer), n.audio, n.video))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_sdp, m)?)?;
    m.add_function(wrap_pyfunction!(serialize_sdp, m)?)?;
    m.add_function(wrap_pyfunction!(build_sdp, m)?)?;
    m.add_function(wrap_pyfunction!(negotiate_sdp, m)?)?;
    Ok(())
}
