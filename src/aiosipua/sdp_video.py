"""Video SDP negotiation and building (RFC 3264)."""

from __future__ import annotations

import logging

from . import _native
from .sdp import SdpMessage, _message
from .sdp_negotiate import _id, _negotiate

logger = logging.getLogger(__name__)


def negotiate_video_sdp(
    offer: SdpMessage,
    local_ip: str,
    video_rtp_port: int,
    supported_video_codecs: list[str] | None = None,
    session_id: str | None = None,
    session_name: str = "-",
    advertised_ip: str | None = None,
) -> tuple[SdpMessage, int]:
    """Build an SDP answer for the video media line (RFC 3264).

    Handles only the ``m=video`` line.  For combined audio+video negotiation
    use :func:`negotiate_av_sdp`.

    Args:
        offer: The remote SDP offer.
        local_ip: Local IP address for the answer.
        video_rtp_port: Local RTP port for video.
        supported_video_codecs: Codec names we accept (default ``["H264"]``).
        session_id: SDP session ID; auto-generated if ``None``.
        session_name: SDP session name.

    Returns:
        ``(answer_sdp, chosen_payload_type)``

    Raises:
        SdpNegotiationError: If no video media or no matching codec.
    """
    answer, _, pt = _negotiate(
        offer,
        advertised_ip or local_ip,
        session_id,
        session_name,
        None,
        (video_rtp_port, ["H264"] if supported_video_codecs is None else supported_video_codecs),
    )
    assert pt is not None
    return answer, pt


def negotiate_av_sdp(
    offer: SdpMessage,
    local_ip: str,
    audio_rtp_port: int,
    video_rtp_port: int,
    *,
    supported_codecs: list[int] | None = None,
    supported_video_codecs: list[str] | None = None,
    dtmf_payload_type: int = 101,
    ptime: int = 20,
    session_id: str | None = None,
    session_name: str = "-",
    advertised_ip: str | None = None,
) -> tuple[SdpMessage, int, int | None]:
    """Negotiate both audio and video media lines in a single SDP answer.

    If the offer has no video, the answer includes only audio.

    Args:
        offer: The remote SDP offer.
        local_ip: Local IP for the answer.
        audio_rtp_port: Local RTP port for audio.
        video_rtp_port: Local RTP port for video.
        supported_codecs: Audio payload types (default ``[0, 8]``).
        supported_video_codecs: Video codec names (default ``["H264"]``).
        dtmf_payload_type: DTMF payload type (default 101).
        ptime: Default packetization time.
        session_id: SDP session ID.
        session_name: SDP session name.

    Returns:
        ``(answer_sdp, audio_payload_type, video_payload_type_or_None)``

    Raises:
        SdpNegotiationError: If no audio media or no matching audio codec.
    """
    answer, pt, video_pt = _negotiate(
        offer,
        advertised_ip or local_ip,
        session_id,
        session_name,
        (
            audio_rtp_port,
            [0, 8] if supported_codecs is None else supported_codecs,
            dtmf_payload_type,
            ptime,
        ),
        (video_rtp_port, ["H264"] if supported_video_codecs is None else supported_video_codecs),
    )
    assert pt is not None
    if video_pt is None and offer.video is not None:
        logger.debug("Video negotiation failed, answering with audio only")
    return answer, pt, video_pt


def build_video_sdp(
    local_ip: str,
    video_rtp_port: int,
    payload_type: int = 96,
    codec_name: str = "H264",
    clock_rate: int = 90000,
    fmtp: str | None = None,
    session_id: str | None = None,
    advertised_ip: str | None = None,
) -> SdpMessage:
    """Build a video-only :class:`SdpMessage` (for outgoing video calls).

    Args:
        local_ip: Local IP address.
        video_rtp_port: RTP port for video.
        payload_type: RTP payload type (default 96).
        codec_name: Codec name (default ``"H264"``).
        clock_rate: RTP clock rate (default 90000).
        fmtp: Optional fmtp parameters.
        session_id: SDP session ID.
        advertised_ip: If set, overrides *local_ip* in SDP ``c=``/``o=``
            lines for NAT traversal.
    """
    return _message(
        _native.build_sdp(
            advertised_ip or local_ip,
            _id(session_id),
            video_rtp_port,
            (payload_type, codec_name, clock_rate, None, fmtp),
            None,
        )
    )
