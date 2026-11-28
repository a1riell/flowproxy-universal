"""Portable filesystem, path, atomic write, and Kodi runtime helpers.

Everything in this module is pure standard library plus *optional* Kodi imports
guarded by ``try/except`` so the same code runs on CPython 3.8-3.14, inside
Kodi 19-21 (Windows, macOS, Linux, Android, iOS/tvOS) and headless in tests.
"""

from __future__ import annotations

import itertools
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
from typing import Dict, Optional, Tuple

ADDON_ID = "service.iptv.flowproxy"

_INVALID_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WHITESPACE_RE = re.compile(r"\s+")
_VERSION_RE = re.compile(r"(\d+)")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_TMP_COUNTER = itertools.count(1)
_WRITABLE_DIR_CACHE: Dict[str, bool] = {}
_WRITABLE_LOCK = threading.Lock()


def sanitize_filename(
    name: str,
    max_len: int = 80,
    fallback: str = "Untitled",
) -> str:
    """Sanitize a filename/folder name safely for Windows NTFS/FAT32 and POSIX."""
    cleaned = _INVALID_FILENAME_RE.sub(" ", str(name or ""))
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip(" .")
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip(" .")
    if not cleaned:
        cleaned = fallback

    stem = cleaned.split(".", 1)[0].strip().upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"
        if max_len > 0 and len(cleaned) > max_len:
            cleaned = cleaned[:max_len].rstrip(" .") or f"_{fallback}"
    return cleaned


def _apply_mode(path: Path, mode: Optional[int]) -> None:
    """Best-effort ``chmod``; Windows/FAT32 simply ignore what they cannot do."""
    if mode is None:
        return
    try:
        os.chmod(str(path), int(mode))
    except (OSError, NotImplementedError, ValueError):
        # Windows only honours the read-only bit and FAT32 has no POSIX modes.
        pass


def _replace_with_retries(
    source: Path,
    target: Path,
    *,
    retries: int,
    base_delay: float,
) -> None:
    """``os.replace`` with exponential backoff for NTFS/AV sharing violations."""
    try:
        attempts = int(retries)
    except (TypeError, ValueError):
        attempts = 5
    attempts = max(1, attempts)
    try:
        delay = max(0.0, float(base_delay))
    except (TypeError, ValueError):
        delay = 0.015

    for attempt in range(attempts):
        try:
            os.replace(str(source), str(target))
            return
        except (PermissionError, OSError):
            if attempt >= attempts - 1:
                raise
            time.sleep(delay * (2 ** attempt))


def atomic_write_bytes(
    path: Path | str,
    data: bytes,
    *,
    fsync: bool = False,
    mode: Optional[int] = None,
    retries: int = 5,
    base_delay: float = 0.015,
) -> Path:
    """Atomically write *data* to *path* (temp file in the same parent dir).

    The temporary handle is always closed *before* :func:`os.replace`, which is
    required on Windows where an open handle blocks the rename. Renames are
    retried with exponential backoff because NTFS/FAT32 and antivirus scanners
    can hold short-lived locks on freshly written files.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{target.name}.tmp-{os.getpid()}-{threading.get_ident()}-{next(_TMP_COUNTER)}"
    tmp_path = target.parent / tmp_name
    try:
        with open(str(tmp_path), "wb") as handle:
            handle.write(bytes(data))
            handle.flush()
            if fsync:
                try:
                    os.fsync(handle.fileno())
                except (OSError, ValueError):
                    pass
        _apply_mode(tmp_path, mode)
        _replace_with_retries(
            tmp_path,
            target,
            retries=retries,
            base_delay=base_delay,
        )
        return target
    finally:
        if tmp_path.exists():
            try:
                os.unlink(str(tmp_path))
            except OSError:
                pass


def atomic_write_text(
    path: Path | str,
    text: str,
    *,
    encoding: str = "utf-8",
    fsync: bool = False,
    mode: Optional[int] = None,
    retries: int = 5,
    base_delay: float = 0.015,
) -> Path:
    """Atomically write text (UTF-8 by default) using :func:`atomic_write_bytes`."""
    return atomic_write_bytes(
        path,
        str(text).encode(encoding),
        fsync=fsync,
        mode=mode,
        retries=retries,
        base_delay=base_delay,
    )


def atomic_replace_file(
    source: Path | str,
    target: Path | str,
    *,
    retries: int = 5,
    base_delay: float = 0.015,
) -> Path:
    """Atomically move/replace *source* onto *target* with retry backoff."""
    src = Path(source)
    dst = Path(target)
    if src == dst:
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    _replace_with_retries(src, dst, retries=retries, base_delay=base_delay)
    return dst


def is_writable_dir(path: Path | str) -> bool:
    """Check if *path* is a writable directory (ACL-accurate, cached per path)."""
    target = Path(path)
    key = str(target)
    with _WRITABLE_LOCK:
        cached = _WRITABLE_DIR_CACHE.get(key)
        if cached is not None:
            return cached

    ok = False
    try:
        target.mkdir(parents=True, exist_ok=True)
        if target.is_dir():
            probe = target / f".flowproxy_wprobe_{os.getpid()}_{next(_TMP_COUNTER)}"
            with open(str(probe), "wb") as handle:
                handle.write(b"1")
            try:
                os.unlink(str(probe))
            except OSError:
                pass
            ok = True
    except OSError:
        ok = False

    with _WRITABLE_LOCK:
        _WRITABLE_DIR_CACHE[key] = ok
    return ok


def clear_writable_dir_cache() -> None:
    """Clear the cached directory writability probe results (primarily for tests)."""
    with _WRITABLE_LOCK:
        _WRITABLE_DIR_CACHE.clear()


def _translate_special(special_url: str) -> str:
    """Translate a ``special://`` URL through Kodi, returning ``""`` if absent."""
    try:
        import xbmcvfs  # type: ignore[import-not-found]

        translate = getattr(xbmcvfs, "translatePath", None)
        if callable(translate):
            translated = str(translate(special_url) or "").strip()
            if translated and translated != special_url:
                return translated
    except Exception:
        pass
    try:
        import xbmc  # type: ignore[import-not-found]

        translate = getattr(xbmc, "translatePath", None)
        if callable(translate):
            translated = str(translate(special_url) or "").strip()
            if translated and translated != special_url:
                return translated
    except Exception:
        pass
    return ""


def translate_special_path(path_or_url: str) -> Path:
    """Normalize ``special://`` URLs, ``~`` and env vars into a native path.

    Remote URLs are returned untouched (as a :class:`Path` wrapper) so callers
    can detect ``http://`` / ``https://`` sources before touching the filesystem.
    """
    raw = str(path_or_url or "").strip()
    if not raw:
        return Path("")

    lowered = raw.lower()
    if lowered.startswith("special://"):
        translated = _translate_special(raw)
        if translated:
            raw = translated
    elif "://" in raw:
        # Not a filesystem path (http://, https://, smb://, ...): never mangle it.
        return Path(raw)

    expanded = os.path.expandvars(os.path.expanduser(raw))
    return Path(expanded)


def get_kodi_userdata_dir() -> Path:
    """Return the Kodi userdata/profile directory across Kodi 19-21 and OSes."""
    translated = _translate_special("special://profile/")
    if translated:
        return Path(translated)

    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        candidate = Path(appdata) / "Kodi" / "userdata"
    elif sys.platform == "darwin":
        candidate = Path.home() / "Library" / "Application Support" / "Kodi" / "userdata"
    else:
        candidate = Path.home() / ".kodi" / "userdata"

    if is_writable_dir(candidate):
        return candidate

    fallback = Path(tempfile.gettempdir()) / "flowproxy_kodi" / "userdata"
    try:
        fallback.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return fallback


def _candidate_profile_dirs(addon_id: str) -> Tuple[Path, ...]:
    return (
        get_kodi_userdata_dir() / "addon_data" / addon_id,
        Path.home() / ".flow_cache",
        Path(tempfile.gettempdir()) / "flowproxy_kodi" / "addon_data" / addon_id,
    )


def get_addon_profile_dir(addon_id: str = ADDON_ID) -> Path:
    """Return a writable profile directory for *addon_id*.

    Resolution order: ``Addon(addon_id).getAddonInfo("profile")`` (translated
    when it is a ``special://`` URL) -> Kodi userdata ``addon_data/<id>`` ->
    ``~/.flow_cache`` -> per-user temp dir. The last candidate is returned even
    if the probe fails so callers always get a usable :class:`Path`.
    """
    addon_id = str(addon_id or ADDON_ID).strip() or ADDON_ID
    try:
        import xbmcaddon  # type: ignore[import-not-found]

        addon = xbmcaddon.Addon(addon_id)
        raw_profile = str(addon.getAddonInfo("profile") or "").strip()
        if raw_profile:
            candidate = translate_special_path(raw_profile)
            if str(candidate) and is_writable_dir(candidate):
                return candidate
    except Exception:
        pass

    candidates = _candidate_profile_dirs(addon_id)
    for candidate in candidates:
        if is_writable_dir(candidate):
            return candidate

    fallback = candidates[-1]
    try:
        fallback.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return fallback


def kodi_major_version(default: int = 20) -> int:
    """Return Kodi major version (19, 20, 21...), or *default* outside Kodi."""
    try:
        import xbmc  # type: ignore[import-not-found]

        raw = str(xbmc.getInfoLabel("System.BuildVersion") or "").strip()
        match = _VERSION_RE.search(raw)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return default


__all__ = [
    "ADDON_ID",
    "sanitize_filename",
    "atomic_write_bytes",
    "atomic_write_text",
    "atomic_replace_file",
    "is_writable_dir",
    "clear_writable_dir_cache",
    "translate_special_path",
    "get_kodi_userdata_dir",
    "get_addon_profile_dir",
    "kodi_major_version",
]
