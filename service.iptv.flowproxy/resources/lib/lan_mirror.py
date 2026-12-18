"""Optional LAN mirror helper with strict validation and circuit breaker.

Only explicit IP literals on private or loopback ranges over plain HTTP are
accepted. Redirects are rejected so a LAN mirror can never bounce a request to
an unrelated host.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
from typing import Dict, Optional
import urllib.error
import urllib.parse
import urllib.request

from .utils import get_addon_setting

MIRROR_COOLDOWN_SECONDS = 120.0

_MIRROR_LOCK = threading.Lock()
_MIRROR_FAIL_UNTIL: float = 0.0
_LAST_MIRROR_BASE: str = ""

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DEFAULT_TIMEOUT = 2.5
_MAX_TIMEOUT = 5.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Reject every HTTP redirect instead of following it."""

    def _reject(self, req, fp, code, msg, headers):
        url = getattr(req, "full_url", None) or str(req)
        raise urllib.error.HTTPError(url, int(code), msg, headers, fp)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._reject(req, fp, code, msg, headers)

    http_error_301 = _reject
    http_error_302 = _reject
    http_error_303 = _reject
    http_error_307 = _reject
    http_error_308 = _reject


def is_valid_lan_mirror_url(raw_url: str) -> str:
    """Return a normalized LAN mirror base URL or ``""`` when invalid."""
    if not isinstance(raw_url, str):
        return ""
    raw = raw_url.strip()
    if not raw or "?" in raw or "#" in raw or "@" in raw:
        return ""
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() != "http":
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    netloc = parsed.netloc
    if not netloc or "@" in netloc:
        return ""
    host = parsed.hostname
    if not host:
        return ""
    if ":" in host and not netloc.startswith("["):
        return ""
    if netloc.endswith(":"):
        return ""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if not (
        (addr.is_private or addr.is_loopback)
        and not (addr.is_multicast or addr.is_unspecified or addr.is_link_local)
    ):
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    path = parsed.path or ""
    if path:
        if not path.startswith("/"):
            return ""
        path = path.rstrip("/")
    host_text = f"[{addr.compressed}]" if addr.version == 6 else addr.compressed
    netloc_norm = host_text + (f":{port}" if port is not None else "")
    return f"http://{netloc_norm}{path}"


def extract_mirror_filename(source_url: str) -> str:
    """Extract a safe mirror filename from a source URL fragment or path."""
    if not isinstance(source_url, str):
        return ""
    raw = source_url.strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    fragment = urllib.parse.unquote(parsed.fragment or "")
    if fragment:
        candidate = fragment
    else:
        path = urllib.parse.unquote(parsed.path or "").rstrip("/")
        candidate = path.rsplit("/", 1)[-1] if path else ""
    if not candidate or candidate in (".", ".."):
        return ""
    if _SAFE_FILENAME_RE.fullmatch(candidate) is None:
        return ""
    return candidate


def build_lan_mirror_url(
    source_url: str, mirror_base: str = ""
) -> Optional[str]:
    """Build a mirror URL if a valid LAN base is configured and not cooling down."""
    global _MIRROR_FAIL_UNTIL, _LAST_MIRROR_BASE
    raw_base = str(mirror_base or "").strip()
    if not raw_base:
        raw_base = str(get_addon_setting("lan_mirror_url", "") or "").strip()
    base = is_valid_lan_mirror_url(raw_base)
    if not base:
        return None
    filename = extract_mirror_filename(source_url)
    with _MIRROR_LOCK:
        if base != _LAST_MIRROR_BASE:
            _LAST_MIRROR_BASE = base
            _MIRROR_FAIL_UNTIL = 0.0
        if time.monotonic() < _MIRROR_FAIL_UNTIL:
            return None
    if not filename:
        return None
    return f"{base}/{filename}"


def record_mirror_success() -> None:
    """Clear the mirror circuit breaker after a successful request."""
    global _MIRROR_FAIL_UNTIL
    with _MIRROR_LOCK:
        _MIRROR_FAIL_UNTIL = 0.0


def record_mirror_failure(cooldown_seconds: float = MIRROR_COOLDOWN_SECONDS) -> None:
    """Open the mirror circuit breaker for ``cooldown_seconds``."""
    global _MIRROR_FAIL_UNTIL
    try:
        cooldown = float(cooldown_seconds)
    except (TypeError, ValueError):
        cooldown = MIRROR_COOLDOWN_SECONDS
    if not math.isfinite(cooldown) or cooldown < 0.0:
        cooldown = MIRROR_COOLDOWN_SECONDS if not math.isfinite(cooldown) else 0.0
    with _MIRROR_LOCK:
        _MIRROR_FAIL_UNTIL = time.monotonic() + cooldown


def reset_mirror_state() -> None:
    """Reset all circuit-breaker state (settings changes / tests)."""
    global _MIRROR_FAIL_UNTIL, _LAST_MIRROR_BASE
    with _MIRROR_LOCK:
        _MIRROR_FAIL_UNTIL = 0.0
        _LAST_MIRROR_BASE = ""


def open_lan_mirror_url(
    mirror_url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = _DEFAULT_TIMEOUT,
):
    """Open a LAN mirror URL with strict validation and no redirects."""
    normalized = is_valid_lan_mirror_url(mirror_url)
    if not normalized:
        raise ValueError("URL de mirror LAN inválida")
    try:
        timeout_value = float(timeout)
    except (TypeError, ValueError):
        timeout_value = _DEFAULT_TIMEOUT
    if not math.isfinite(timeout_value):
        timeout_value = _DEFAULT_TIMEOUT
    safe_timeout = max(0.1, min(timeout_value, _MAX_TIMEOUT))
    req = urllib.request.Request(
        normalized,
        headers=dict(headers or {}),
        method="GET",
    )
    opener = urllib.request.build_opener(_NoRedirect())
    return opener.open(req, timeout=safe_timeout)
