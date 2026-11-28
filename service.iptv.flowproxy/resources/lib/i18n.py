"""Lightweight Kodi localization helper with safe fallback outside Kodi.

Python 3.8-3.14 and Kodi 19-21 compatible. Empty translations are never
cached, so a missing ``strings.po`` entry can be fixed (or an add-on reloaded)
without restarting the interpreter.
"""

from __future__ import annotations

import threading
from typing import Dict

ADDON_ID = "service.iptv.flowproxy"

_LOCK = threading.Lock()
_CACHE: Dict[int, str] = {}


def L(string_id: int, fallback: str = "") -> str:
    """Return the localized string for *string_id*, else *fallback*.

    Inside Kodi the value comes from
    ``xbmcaddon.Addon("service.iptv.flowproxy").getLocalizedString(id)``.
    Outside Kodi (or when the id is unknown/empty) the fallback is returned and
    nothing is memoized, keeping the cache free of empty strings.
    """
    try:
        key = int(string_id)
    except (TypeError, ValueError):
        return fallback

    with _LOCK:
        cached = _CACHE.get(key)
        if cached is not None:
            return cached

    resolved = ""
    try:
        import xbmcaddon  # type: ignore[import-not-found]

        addon = xbmcaddon.Addon(ADDON_ID)
        resolved = str(addon.getLocalizedString(key) or "").strip()
    except Exception:
        resolved = ""

    if not resolved:
        return fallback

    with _LOCK:
        _CACHE[key] = resolved
    return resolved


def clear_i18n_cache() -> None:
    """Clear the localized string cache (primarily for tests or re-imports)."""
    with _LOCK:
        _CACHE.clear()


__all__ = ["ADDON_ID", "L", "clear_i18n_cache"]
