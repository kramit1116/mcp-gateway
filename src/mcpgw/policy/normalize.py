"""Normalise argument values before a rule looks at them, so an encoded variant cannot slip past.

A rule that says "path under /srv/files" must see the same path the tool will open. We therefore compare the
normalised form: NFKC (look-alike and full-width characters become plain ones), invisible and control characters
removed, percent-encoding decoded (repeatedly, up to a limit), backslashes read as separators, and `.`/`..` resolved.
Anything that still looks odd after that (a NUL byte, too many decoding rounds) is reported, and the rules treat it
as "does not match" for allow rules.
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

_INVISIBLE = {"​", "‌", "‍", "⁠", "﻿", "­"}
MAX_DECODE_ROUNDS = 3


class Suspicious(ValueError):
    """The value cannot be normalised safely."""


def text(value: str) -> str:
    out = unicodedata.normalize("NFKC", value)
    out = "".join(c for c in out if c not in _INVISIBLE and (c in "\t\n" or unicodedata.category(c) != "Cc"))
    return out


def _decode(value: str) -> str:
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = unquote(value)
        if decoded == value:
            return text(value)
        value = text(decoded)
    if unquote(value) != value:
        raise Suspicious("too many rounds of percent-encoding")
    return value


def path(value: str) -> str:
    """Resolve to an absolute-looking POSIX path; raises `Suspicious` for NUL bytes or endless encoding."""
    if "\x00" in value or "%00" in value.lower():
        raise Suspicious("NUL byte in path")
    decoded = _decode(value).replace("\\", "/")
    if "\x00" in decoded:
        raise Suspicious("NUL byte in path")
    absolute = decoded.startswith("/")
    resolved = posixpath.normpath(decoded)
    if resolved == ".":
        resolved = ""
    if absolute and not resolved.startswith("/"):
        resolved = "/" + resolved
    if resolved.startswith("//"):
        resolved = "/" + resolved.lstrip("/")
    return resolved


def is_under(candidate: str, prefix: str) -> bool:
    base = path(prefix).rstrip("/")
    norm = path(candidate)
    return norm == base or norm.startswith(base + "/")


@dataclass(frozen=True)
class Url:
    scheme: str
    host: str
    port: int | None
    has_userinfo: bool


def url(value: str) -> Url:
    """Parse a URL the way an HTTP client would. User-info (`http://good.test@evil.test/`) is flagged, not trusted."""
    cleaned = text(value).strip()
    if "\\" in cleaned.split("?")[0].split("#")[0]:
        raise Suspicious("backslash in URL")
    parts = urlsplit(cleaned)
    if not parts.scheme or not parts.hostname:
        raise Suspicious("URL without scheme or host")
    host = parts.hostname.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise Suspicious("invalid host name") from e
    if not re.fullmatch(r"[a-z0-9.:_-]+", host):  # "%" and anything else: another parser may read it differently
        raise Suspicious("unusual character in host name")
    try:
        port = parts.port
    except ValueError as e:
        raise Suspicious("invalid port") from e
    return Url(parts.scheme.lower(), host, port, "@" in parts.netloc)


def host_matches(host: str, allowed: list[str]) -> bool:
    """Exact host, or a subdomain when the entry starts with `*.`."""
    for entry in allowed:
        entry = entry.lower().rstrip(".")
        if entry.startswith("*."):
            if host.endswith(entry[1:]) and host != entry[2:]:
                return True
        elif host == entry:
            return True
    return False
