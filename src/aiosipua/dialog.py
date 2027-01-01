"""SIP dialog state machine (RFC 3261 §12).

A dialog is a peer-to-peer SIP relationship established by an INVITE
transaction.  This module tracks the dialog lifecycle (Early → Confirmed →
Terminated) and provides helpers to create in-dialog requests and responses
with proper Route/Record-Route handling.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import _native
from .utils import generate_branch, generate_tag

if TYPE_CHECKING:
    from .message import SipRequest, SipResponse


class DialogState(enum.Enum):
    """Dialog lifecycle states (RFC 3261 §12)."""

    EARLY = "early"
    CONFIRMED = "confirmed"
    TERMINATED = "terminated"


@dataclass
class Dialog:
    """A SIP dialog — a persistent relationship between two UAs.

    Created from an INVITE transaction.  Tracks the call-id, local/remote
    tags, CSeq counters, and the route set derived from Record-Route headers.
    """

    call_id: str = ""
    local_tag: str = ""
    remote_tag: str = ""
    local_uri: str = ""
    remote_uri: str = ""
    remote_target: str = ""
    route_set: list[str] = field(default_factory=list)
    local_cseq: int = 0
    remote_cseq: int = 0
    state: DialogState = DialogState.EARLY
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def id(self) -> tuple[str, str, str]:
        """Dialog identifier: ``(call_id, local_tag, remote_tag)``."""
        return (self.call_id, self.local_tag, self.remote_tag)

    def confirm(self) -> None:
        """Transition from EARLY to CONFIRMED (on 2xx response)."""
        if self.state == DialogState.EARLY:
            self.state = DialogState.CONFIRMED

    def terminate(self) -> None:
        """Transition to TERMINATED."""
        self.state = DialogState.TERMINATED

    def next_cseq(self) -> int:
        """Increment and return the next local CSeq number."""
        self.local_cseq += 1
        return self.local_cseq

    def create_request(
        self,
        method: str,
        *,
        via_host: str = "0.0.0.0",
        via_port: int = 5060,
        via_transport: str = "UDP",
    ) -> SipRequest:
        """Create an in-dialog request with proper headers and Route set.

        Builds the request URI from the remote target, sets From/To/Call-ID
        from the dialog, and inserts Route headers from the route set.
        """
        return self._request(method, via_host, via_port, via_transport)

    def create_response(
        self,
        request: SipRequest,
        status_code: int,
        reason_phrase: str = "",
        *,
        contact: str | None = None,
    ) -> SipResponse:
        """Create a response to an in-dialog request.

        Copies Via, From, To (adding local tag), Call-ID, and CSeq from
        the request.
        """
        from .message import SipResponse

        reason, headers = _native.dialog_response(
            self._fields(), _request_fields(request), status_code, reason_phrase, contact
        )
        response = SipResponse(status_code=status_code, reason_phrase=reason)
        for k, v in headers:
            response.headers.append(k, v)
        return response

    def _fields(self) -> _native._Dialog:
        return (
            self.call_id,
            self.local_tag,
            self.remote_tag,
            self.local_uri,
            self.remote_uri,
            self.remote_target,
            self.route_set,
            self.local_cseq,
            self.remote_cseq,
        )

    def _request(
        self,
        method: str,
        host: str,
        port: int,
        transport: str = "UDP",
        *,
        initial: bool = False,
        ack: int | None = None,
    ) -> SipRequest:
        route = (host, port, transport, generate_branch())
        seq, fields = _native.dialog_request(self._fields(), method, route, initial, ack)
        self.local_cseq = seq
        return _request_from_fields(method, fields)


def _request_fields(request: SipRequest) -> _native._Request:
    return (request.uri, [(k, v) for k, values in request.headers.items() for v in values])


def _request_from_fields(method: str, fields: _native._Request) -> SipRequest:
    from .message import SipRequest

    uri, headers = fields
    request = SipRequest(method=method, uri=uri)
    for k, v in headers:
        request.headers.append(k, v)
    return request


def _cancel(invite: SipRequest) -> SipRequest:
    return _request_from_fields("CANCEL", _native.cancel(_request_fields(invite)))


def create_dialog_from_request(
    request: SipRequest,
    *,
    local_tag: str | None = None,
    local_uri: str | None = None,
) -> Dialog:
    """Create a UAS dialog from an incoming INVITE request.

    Extracts Call-ID, From tag (remote), To URI (local), Contact (remote
    target), and Record-Route headers (reversed for UAS route set).

    Args:
        request: The incoming INVITE request.
        local_tag: Tag for our side; auto-generated if ``None``.
        local_uri: Our URI; derived from the To header if ``None``.
    """
    return Dialog(
        *_native.incoming_dialog(_request_fields(request), local_tag, local_uri, generate_tag())
    )


def dialog_matches(dialog: Dialog, request: SipRequest) -> bool:
    """Check an in-dialog request's tags against the dialog (RFC 3261 §12.2.2).

    A request claiming an existing Call-ID but carrying the wrong From/To
    tags does not belong to the dialog and must be answered with 481.
    """
    return _native.dialog_matches(dialog._fields(), _request_fields(request))


def remote_cseq_valid(dialog: Dialog, request: SipRequest) -> bool:
    """Validate and record the remote CSeq (RFC 3261 §12.2.2).

    In-dialog requests must carry a CSeq strictly higher than the last one
    seen; on success the dialog's ``remote_cseq`` is updated.
    """
    cseq = request.cseq
    if cseq is None or not _native.remote_cseq_valid(dialog.remote_cseq, cseq.seq):
        return False
    dialog.remote_cseq = cseq.seq
    return True


def _default_reason(status_code: int) -> str:
    """Return a default reason phrase for common status codes."""
    return _native.default_reason(status_code)
