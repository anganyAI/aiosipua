"""Parsing and serialization of structured SIP header values.

The wire codecs for URIs, addresses, Via, CSeq, and auth headers — the
data model lives in :mod:`aiosipua.headers`, which re-exports everything
here for the public API.
"""

from __future__ import annotations

from typing import Literal, overload

from . import _native
from .headers import Address, AuthChallenge, AuthCredentials, CSeq, SipUri, Via

# --- Parse functions ---


def _uri(fields: _native._Uri) -> SipUri:
    scheme, user, host, port, params, headers = fields
    return SipUri(scheme, user, host, port, dict(params), dict(headers))


def _fields(uri: SipUri) -> _native._Uri:
    return (
        uri.scheme,
        uri.user,
        uri.host,
        uri.port,
        list(uri.params.items()),
        list(uri.headers.items()),
    )


def parse_params(s: str) -> dict[str, str | None]:
    """Parse ``;key=value`` parameters from a string.

    Returns a dict where valueless params map to ``None``.
    """
    return dict(_native.parse_params(s))


def parse_uri(s: str) -> SipUri:
    """Parse a SIP/SIPS URI string into a :class:`SipUri`."""
    return _uri(_native.parse_uri(s))


def stringify_uri(uri: SipUri) -> str:
    """Serialize a :class:`SipUri` back to string form."""
    return _native.stringify_uri(_fields(uri))


def parse_address(s: str) -> Address:
    """Parse a SIP address (name-addr or addr-spec) into an :class:`Address`."""
    name, uri, params = _native.parse_address(s)
    return Address(name, _uri(uri), dict(params))


def stringify_address(addr: Address) -> str:
    """Serialize an :class:`Address` back to string form."""
    return _native.stringify_address(
        (addr.display_name, _fields(addr.uri), list(addr.params.items()))
    )


def parse_via(s: str) -> Via:
    """Parse a Via header value into a :class:`Via`."""
    protocol, transport, host, port, params = _native.parse_via(s)
    return Via(protocol, transport, host, port, dict(params))


def stringify_via(via: Via) -> str:
    """Serialize a :class:`Via` back to string form."""
    return _native.stringify_via(
        (via.protocol, via.transport, via.host, via.port, list(via.params.items()))
    )


def parse_cseq(s: str) -> CSeq:
    """Parse a CSeq header value into a :class:`CSeq`."""
    number, method = _native.parse_cseq(s)
    return CSeq(int(number), method)


def stringify_cseq(cseq: CSeq) -> str:
    """Serialize a :class:`CSeq` back to string form."""
    return f"{cseq.seq} {cseq.method}"


@overload
def parse_auth(s: str) -> AuthChallenge: ...
@overload
def parse_auth(s: str, *, credentials: Literal[False]) -> AuthChallenge: ...
@overload
def parse_auth(s: str, *, credentials: Literal[True]) -> AuthCredentials: ...


def parse_auth(s: str, *, credentials: bool = False) -> AuthChallenge | AuthCredentials:
    """Parse an auth header (WWW-Authenticate, Authorization, etc.)."""
    scheme, fields = _native.parse_auth(s)
    return (AuthCredentials if credentials else AuthChallenge)(scheme, dict(fields))


def stringify_auth(auth: AuthChallenge | AuthCredentials) -> str:
    """Serialize an auth challenge or credentials back to string form."""
    return _native.stringify_auth(
        auth.scheme, list(auth.params.items()), isinstance(auth, AuthCredentials)
    )
