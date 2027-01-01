"""SDP offer building and offer/answer negotiation (RFC 3264).

The SDP data model, parser, and serializer live in :mod:`aiosipua.sdp`,
which re-exports the public entry points here (:func:`build_sdp`,
:func:`negotiate_sdp`).
"""

from __future__ import annotations

import time

from . import _native
from .sdp import SdpMessage, _fields, _message


def _id(session_id: str | None) -> str:
    return str(int(time.time())) if session_id is None else session_id


def build_sdp(
    local_ip: str,
    rtp_port: int,
    payload_type: int,
    codec_name: str,
    sample_rate: int = 8000,
    dtmf_payload_type: int = 101,
    ptime: int = 20,
    session_id: str | None = None,
    advertised_ip: str | None = None,
) -> SdpMessage:
    """Build a complete :class:`SdpMessage` from scratch (for outgoing calls).

    Args:
        local_ip: Local IP address for ``c=`` and ``o=`` lines.
        rtp_port: RTP port for the ``m=`` line.
        payload_type: RTP payload type number for the chosen codec.
        codec_name: Codec encoding name (e.g. ``"PCMU"``, ``"PCMA"``).
        sample_rate: Codec clock rate in Hz (default 8000).
        dtmf_payload_type: Payload type for telephone-event (default 101).
        ptime: Packetization time in ms (default 20).
        session_id: SDP session ID; auto-generated from timestamp if ``None``.
        advertised_ip: If set, overrides *local_ip* in SDP ``c=``/``o=``
            lines for NAT traversal.
    """
    return _message(
        _native.build_sdp(
            advertised_ip or local_ip,
            _id(session_id),
            rtp_port,
            (payload_type, codec_name, sample_rate, None, None),
            (dtmf_payload_type, ptime),
        )
    )


class SdpNegotiationError(Exception):
    """Raised when SDP offer/answer negotiation fails."""


def _negotiate(
    offer: SdpMessage,
    address: str,
    session_id: str | None,
    name: str,
    audio: _native._Audio | None,
    video: _native._Video | None,
) -> tuple[SdpMessage, int | None, int | None]:
    try:
        fields, audio_pt, video_pt = _native.negotiate_sdp(
            _fields(offer), address, _id(session_id), name, audio, video
        )
    except ValueError as exc:
        raise SdpNegotiationError(str(exc)) from exc
    return _message(fields), audio_pt, video_pt


def negotiate_sdp(
    offer: SdpMessage,
    local_ip: str,
    rtp_port: int,
    supported_codecs: list[int] | None = None,
    dtmf_payload_type: int = 101,
    ptime: int = 20,
    session_id: str | None = None,
    session_name: str = "-",
    advertised_ip: str | None = None,
) -> tuple[SdpMessage, int]:
    """Build an SDP answer from an offer (RFC 3264).

    Codec selection follows the offerer's preference order: the first offered
    codec whose payload type appears in *supported_codecs* is chosen.

    Args:
        offer: The remote SDP offer.
        local_ip: Local IP address for the answer.
        rtp_port: Local RTP port.
        supported_codecs: Payload types we accept (default ``[0, 8]`` = PCMU, PCMA).
        dtmf_payload_type: Payload type for telephone-event in the answer
            (default 101). Set to ``0`` to disable.
        ptime: Default packetization time if not specified in the offer.
        session_id: SDP session ID; auto-generated if ``None``.
        session_name: SDP session name (``s=`` line); defaults to ``"-"``.
        advertised_ip: If set, overrides *local_ip* in SDP ``c=``/``o=``
            lines for NAT traversal.

    Returns:
        ``(answer_sdp, chosen_payload_type)``

    Raises:
        SdpNegotiationError: If no offered codec matches *supported_codecs*, or
            if the offer has no audio media.
    """
    answer, pt, _ = _negotiate(
        offer,
        advertised_ip or local_ip,
        session_id,
        session_name,
        (
            rtp_port,
            [0, 8] if supported_codecs is None else supported_codecs,
            dtmf_payload_type,
            ptime,
        ),
        None,
    )
    assert pt is not None
    return answer, pt
