"""SDP parsing, building, and negotiation (RFC 4566, RFC 3264)."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import _native

# --- Dataclasses ---


@dataclass
class Origin:
    """SDP ``o=`` field."""

    username: str = "-"
    session_id: str = "0"
    session_version: str = "0"
    net_type: str = "IN"
    addr_type: str = "IP4"
    address: str = "0.0.0.0"


@dataclass
class ConnectionData:
    """SDP ``c=`` field."""

    net_type: str = "IN"
    addr_type: str = "IP4"
    address: str = "0.0.0.0"


@dataclass
class Bandwidth:
    """SDP ``b=`` field."""

    bwtype: str = "AS"
    bandwidth: int = 0


@dataclass
class TimingField:
    """SDP ``t=`` field."""

    start_time: int = 0
    stop_time: int = 0


@dataclass
class Codec:
    """A codec extracted from rtpmap/fmtp attributes."""

    payload_type: int = 0
    encoding_name: str = ""
    clock_rate: int = 0
    channels: int | None = None
    fmtp: str | None = None


@dataclass
class MediaDescription:
    """SDP ``m=`` section and its associated fields."""

    media: str = ""
    port: int = 0
    proto: str = "RTP/AVP"
    formats: list[str] = field(default_factory=list)
    connection: ConnectionData | None = None
    bandwidths: list[Bandwidth] = field(default_factory=list)
    attributes: dict[str, list[str]] = field(default_factory=dict)
    codecs: list[Codec] = field(default_factory=list)

    @property
    def direction(self) -> str:
        """Media direction: sendrecv, sendonly, recvonly, or inactive."""
        for d in ("sendrecv", "sendonly", "recvonly", "inactive"):
            if d in self.attributes:
                return d
        return "sendrecv"  # default per RFC 3264


@dataclass
class SdpMessage:
    """A complete SDP session description."""

    version: int = 0
    origin: Origin = field(default_factory=Origin)
    session_name: str = " "
    connection: ConnectionData | None = None
    bandwidths: list[Bandwidth] = field(default_factory=list)
    timing: TimingField = field(default_factory=TimingField)
    attributes: dict[str, list[str]] = field(default_factory=dict)
    media: list[MediaDescription] = field(default_factory=list)

    @property
    def audio(self) -> MediaDescription | None:
        """First audio :class:`MediaDescription`, or ``None``."""
        for m in self.media:
            if m.media == "audio":
                return m
        return None

    @property
    def video(self) -> MediaDescription | None:
        """First video :class:`MediaDescription`, or ``None``."""
        for m in self.media:
            if m.media == "video":
                return m
        return None

    @property
    def rtp_address(self) -> tuple[str, int] | None:
        """``(ip, port)`` for the first audio media stream.

        Uses the media-level ``c=`` if present, otherwise the session-level ``c=``.
        """
        audio = self.audio
        if audio is None:
            return None
        conn = audio.connection or self.connection
        if conn is None:
            return None
        return (conn.address, audio.port)

    @property
    def video_rtp_address(self) -> tuple[str, int] | None:
        """``(ip, port)`` for the first video media stream."""
        video = self.video
        if video is None:
            return None
        conn = video.connection or self.connection
        if conn is None:
            return None
        return (conn.address, video.port)


def _net(c: ConnectionData | None) -> _native._Net | None:
    return (c.net_type, c.addr_type, c.address) if c else None


def _bandwidths(items: list[Bandwidth]) -> _native._Bandwidths:
    return [(b.bwtype, b.bandwidth) for b in items]


def _fields(s: SdpMessage) -> _native._Sdp:
    o = s.origin
    media: list[_native._Media] = []
    for m in s.media:
        codecs = [
            (c.payload_type, c.encoding_name, c.clock_rate, c.channels, c.fmtp) for c in m.codecs
        ]
        media.append(
            (
                m.media,
                m.port,
                m.proto,
                m.formats,
                _net(m.connection),
                _bandwidths(m.bandwidths),
                list(m.attributes.items()),
                codecs,
            )
        )
    return (
        s.version,
        (o.username, o.session_id, o.session_version, (o.net_type, o.addr_type, o.address)),
        s.session_name,
        _net(s.connection),
        _bandwidths(s.bandwidths),
        (s.timing.start_time, s.timing.stop_time),
        list(s.attributes.items()),
        media,
    )


def _message(fields: _native._Sdp) -> SdpMessage:
    version, (user, sid, revision, network), name, conn, bandwidths, timing, attributes, tracks = (
        fields
    )
    media = [
        MediaDescription(
            kind,
            port,
            proto,
            formats,
            ConnectionData(*addr) if addr else None,
            [Bandwidth(*b) for b in bw],
            dict(attrs),
            [Codec(*c) for c in codecs],
        )
        for kind, port, proto, formats, addr, bw, attrs, codecs in tracks
    ]
    return SdpMessage(
        version,
        Origin(user, sid, revision, *network),
        name,
        ConnectionData(*conn) if conn else None,
        [Bandwidth(*b) for b in bandwidths],
        TimingField(*timing),
        dict(attributes),
        media,
    )


def parse_sdp(data: str) -> SdpMessage:
    """Parse an SDP body string into an :class:`SdpMessage`.

    Raises:
        TypeError: If *data* is bytes — SIP message bodies are raw bytes,
            decode first (e.g. ``parse_sdp(message.text)``).
    """
    if isinstance(data, bytes | bytearray):
        raise TypeError("parse_sdp expects text — pass message.text, not message.body")
    return _message(_native.parse_sdp(data))


# --- Serialization ---


def serialize_sdp(sdp: SdpMessage) -> str:
    """Serialize an :class:`SdpMessage` to an SDP body string."""
    return _native.serialize_sdp(_fields(sdp))


from .sdp_negotiate import (  # noqa: E402  (facade re-export)
    SdpNegotiationError,
    build_sdp,
    negotiate_sdp,
)

__all__ = [
    "Bandwidth",
    "Codec",
    "ConnectionData",
    "MediaDescription",
    "Origin",
    "SdpMessage",
    "SdpNegotiationError",
    "TimingField",
    "build_sdp",
    "negotiate_sdp",
    "parse_sdp",
    "serialize_sdp",
]
