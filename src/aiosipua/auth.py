"""SIP digest authentication (RFC 7616 / RFC 8760, with RFC 2617 fallback).

Builds Authorization / Proxy-Authorization credentials from a server
challenge.  Supports ``algorithm=MD5`` and ``SHA-256``, ``qop="auth"``
(with cnonce and nonce-count), and echoes ``opaque``.

Not supported: ``auth-int`` and the ``-sess`` algorithm variants.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import _native

if TYPE_CHECKING:
    from .headers import AuthChallenge
    from .message import SipResponse

from .headers import AuthCredentials


@dataclass
class SipDigestAuth:
    """Credentials for SIP digest authentication."""

    username: str
    password: str


def build_credentials(
    auth: SipDigestAuth,
    challenge: AuthChallenge,
    method: str,
    uri: str,
    *,
    nonce_count: int = 1,
    cnonce: str | None = None,
) -> AuthCredentials | None:
    """Compute digest credentials answering *challenge* (RFC 7616 §3.4).

    Args:
        auth: Username and password.
        challenge: Parsed WWW-Authenticate / Proxy-Authenticate value.
        method: The SIP method being authenticated (e.g. ``"INVITE"``).
        uri: The request URI (digest-uri).
        nonce_count: Times this nonce has been used, including this request.
        cnonce: Client nonce; auto-generated if ``None``.

    Returns:
        The :class:`AuthCredentials` to serialize into an Authorization /
        Proxy-Authorization header, or ``None`` if the challenge cannot be
        answered (non-digest scheme, missing nonce, unsupported algorithm,
        or qop offered without ``auth``).
    """
    params = _native.digest(
        (auth.username, auth.password),
        (challenge.scheme, list(challenge.params.items())),
        (method, uri),
        nonce_count,
        cnonce,
        hashlib.new,
        os.urandom,
    )
    return AuthCredentials(scheme="Digest", params=dict(params)) if params is not None else None


def answer_challenge(
    auth: SipDigestAuth,
    response: SipResponse,
    status: int,
    method: str,
    uri: str,
) -> tuple[str, str] | None:
    """Answer the 401/407 challenge carried by *response* (RFC 3261 §22).

    Returns the ``(header name, header value)`` pair to set on the retried
    request — ``Authorization`` for a 401, ``Proxy-Authorization`` for a
    407 — or ``None`` if the challenge cannot be answered.
    """
    from .headers import parse_auth, stringify_auth

    challenge_header = "WWW-Authenticate" if status == 401 else "Proxy-Authenticate"
    challenge_str = response.get_header(challenge_header)
    if not challenge_str:
        return None

    credentials = build_credentials(auth, parse_auth(challenge_str), method, uri)
    if credentials is None:
        return None

    header_name = "Authorization" if status == 401 else "Proxy-Authorization"
    return header_name, stringify_auth(credentials)
