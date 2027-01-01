"""SIP message model: parsing, serialization, and structured accessors.

Bodies are raw ``bytes`` — SIP bodies are octet streams (RFC 3261 §7.4)
and may carry non-UTF-8 payloads.  Use :attr:`SipMessage.text` to read or
write a body as UTF-8 text.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from . import _native
from .headers import (
    Address,
    CaseInsensitiveDict,
    CSeq,
    Via,
    parse_address,
    parse_cseq,
    parse_via,
    stringify_address,
    stringify_cseq,
    stringify_via,
)

logger = logging.getLogger(__name__)

# Hard cap on header count per message — beyond this is hostile input
MAX_HEADERS = _native.MAX_HEADERS

# Mandatory request headers (RFC 3261 §8.1.1); Max-Forwards excluded on
# purpose — established UAs routinely omit it on in-dialog requests
REQUIRED_REQUEST_HEADERS = ("via", "from", "to", "call-id", "cseq")


def missing_required_headers(request: SipRequest) -> list[str]:
    """Names of mandatory headers absent from the request (RFC 3261 §8.1.1)."""
    return [name for name in REQUIRED_REQUEST_HEADERS if not request.headers.get(name)]


@dataclass
class SipMessage:
    """Base class for SIP messages."""

    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    body: bytes = b""

    @staticmethod
    def parse(data: bytes | str) -> SipRequest | SipResponse:
        """Parse a raw SIP message (wire bytes or text) into a typed message object.

        Headers are decoded as UTF-8 (lossily — they are ASCII on a
        compliant wire); the body is kept as raw bytes and reconciled with
        Content-Length (RFC 3261 §18.3): extra bytes are trimmed, a short
        body is kept but logged.

        Raises:
            ValueError: If the message cannot be parsed.
        """
        raw = data.encode("utf-8") if isinstance(data, str) else data

        # Split headers from body, preserving body content as-is
        code, method, tail, fields, body, mismatch = _native.parse_message(bytes(raw))
        if mismatch:
            actual, declared = mismatch
            if actual > declared:
                logger.warning(
                    "Body longer than Content-Length (%d > %d) — trimming", actual, declared
                )
            else:
                logger.warning("Body shorter than Content-Length (%d < %d)", actual, declared)
        headers = CaseInsensitiveDict()
        for name, value in fields:
            headers.append(name, value)
        if code is not None:
            return SipResponse(headers=headers, body=body, status_code=code, reason_phrase=tail)
        return SipRequest(headers=headers, body=body, method=method, uri=tail)

    def serialize(self) -> str:
        """Textual view of the wire format (lossy when the body is binary)."""
        return bytes(self).decode("utf-8", errors="replace")

    def _start_line(self) -> str:
        raise NotImplementedError

    def __bytes__(self) -> bytes:
        """Wire format: headers with an exact Content-Length, then the raw body."""
        self.headers.set_single("Content-Length", str(len(self.body)))

        fields = [(name, v) for name, values in self.headers.items() for v in values]
        return _native.encode_message(self._start_line(), fields, bytes(self.body))

    @property
    def text(self) -> str:
        """The body decoded as UTF-8 (lossily)."""
        return self.body.decode("utf-8", errors="replace")

    @text.setter
    def text(self, value: str) -> None:
        self.body = value.encode("utf-8")

    # --- Header convenience methods ---

    def get_header(self, name: str) -> str | None:
        """Get the first value of a header."""
        return self.headers.get_first(name)

    def get_header_values(self, name: str) -> list[str]:
        """Get all values for a header."""
        return self.headers.get(name)

    def set_header(self, name: str, value: str) -> None:
        """Set a header to a single value."""
        self.headers.set_single(name, value)

    def add_header(self, name: str, value: str) -> None:
        """Append a value to a header."""
        self.headers.append(name, value)

    def remove_header(self, name: str) -> None:
        """Remove all values for a header."""
        self.headers.remove(name)

    # --- Structured property accessors (lazy parsing) ---

    @property
    def via(self) -> list[Via]:
        """All Via headers, parsed into :class:`Via` objects."""
        return [parse_via(v) for v in self.headers.get("via")]

    @via.setter
    def via(self, vias: list[Via]) -> None:
        self.headers.remove("via")
        for v in vias:
            self.headers.append("Via", stringify_via(v))

    @property
    def from_addr(self) -> Address | None:
        """The From header, parsed into an :class:`Address`."""
        raw = self.headers.get_first("from")
        return parse_address(raw) if raw else None

    @from_addr.setter
    def from_addr(self, addr: Address) -> None:
        self.headers.set_single("From", stringify_address(addr))

    @property
    def to_addr(self) -> Address | None:
        """The To header, parsed into an :class:`Address`."""
        raw = self.headers.get_first("to")
        return parse_address(raw) if raw else None

    @to_addr.setter
    def to_addr(self, addr: Address) -> None:
        self.headers.set_single("To", stringify_address(addr))

    @property
    def cseq(self) -> CSeq | None:
        """The CSeq header, parsed into a :class:`CSeq`."""
        raw = self.headers.get_first("cseq")
        return parse_cseq(raw) if raw else None

    @cseq.setter
    def cseq(self, cseq: CSeq) -> None:
        self.headers.set_single("CSeq", stringify_cseq(cseq))

    @property
    def call_id(self) -> str | None:
        """The Call-ID header value."""
        return self.headers.get_first("call-id")

    @call_id.setter
    def call_id(self, value: str) -> None:
        self.headers.set_single("Call-ID", value)

    @property
    def contact(self) -> list[Address]:
        """All Contact headers, parsed into :class:`Address` objects."""
        return [parse_address(v) for v in self.headers.get("contact")]

    @contact.setter
    def contact(self, addrs: list[Address]) -> None:
        self.headers.remove("contact")
        for a in addrs:
            self.headers.append("Contact", stringify_address(a))

    @property
    def content_type(self) -> str | None:
        """The Content-Type header value."""
        return self.headers.get_first("content-type")

    @content_type.setter
    def content_type(self, value: str) -> None:
        self.headers.set_single("Content-Type", value)

    @property
    def content_length(self) -> int:
        """The Content-Length header value (defaults to 0)."""
        raw = self.headers.get_first("content-length")
        return int(raw) if raw else 0

    @content_length.setter
    def content_length(self, value: int) -> None:
        self.headers.set_single("Content-Length", str(value))


@dataclass
class SipRequest(SipMessage):
    """A SIP request message."""

    method: str = ""
    uri: str = ""

    def _start_line(self) -> str:
        return f"{self.method} {self.uri} SIP/2.0"


@dataclass
class SipResponse(SipMessage):
    """A SIP response message."""

    status_code: int = 0
    reason_phrase: str = ""

    def _start_line(self) -> str:
        return f"SIP/2.0 {self.status_code} {self.reason_phrase}"
