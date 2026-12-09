from __future__ import annotations

import gzip
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Union
import hashlib

PLAYLIST_NAME = "playlist.m3u"
EPG_NAME = "epg.xml.gz"
META_NAME = "prewarm_meta.json"
VAULT_NAME = "flow_keys_vault.json"
DISNEY_BINDINGS_NAME = "disney_bindings.json"
DISNEY_SESSION_NAME = "disney_session.json"
DGO_SESSION_NAME = "dgo_session.json"
DGO_DEVICE_CREDS_NAME = "dgo_device_credentials.json"
DGO_KEYS_VAULT_NAME = "dgo_keys_vault.json"
DGO_CHANNELS_NAME = "dgo_channels.json"
SETTINGS_NAME = "settings.xml"
_PLAYLIST_MTIME_DEPS = (
    VAULT_NAME,
    DISNEY_BINDINGS_NAME,
    DGO_KEYS_VAULT_NAME,
    DGO_CHANNELS_NAME,
    SETTINGS_NAME,
)
_PLAYLIST_PRESENCE_DEPS = (
    ("has_disney_session", DISNEY_SESSION_NAME),
    ("has_dgo_session", DGO_SESSION_NAME),
    ("has_dgo_device_creds", DGO_DEVICE_CREDS_NAME),
)
_META_LOCK = threading.Lock()
_LOCAL_URL = re.compile(rb"^(?:https?://(?:127\.0\.0\.1|localhost)(?::\d+)?(?:/|$)|plugin://|special://)", re.I)
_SECRET_RE = re.compile(
    rb"(eyJ[A-Za-z0-9_-]{10,}|\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b|"
    rb"refresh_token|access_token|token\s*=|jwt\s*=|(?<![A-Za-z_])key\s*=|"
    rb"(?<![A-Za-z_])auth\s*=|"
    rb"pass(?:word|wd|phrase)?\s*=|\|Authorization=|authorization\s*=|sig\s*=)", re.I
)
_HARD_SECRET_RE = re.compile(
    rb"(eyJ[A-Za-z0-9_-]{10,}|\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b)", re.I
)
# Líneas KODIPROP legítimas que no deben invalidar el snapshot:
#  - ClearKey W3C inyectada por la bóveda local o endpoint local DGO.
#  - Licencia Widevine servida por el propio proxy local (Disney+ / DGO).
_ALLOWED_KODIPROP_RE = re.compile(
    rb"^#KODIPROP:.*(?:inputstream\.adaptive\.drm_legacy=org\.w3\.clearkey\|"
    rb"|inputstream\.adaptive\.license_key=https?://(?:127\.0\.0\.1|localhost)"
    rb"(?::\d+)?/(?:disney|dgo)/license/)",
    re.I,
)
_PUBLIC_URL_RE = re.compile(rb"^https?://", re.I)


@dataclass(frozen=True)
class Snapshot:
    payload: bytes
    etag: str
    saved_at: float
    is_gzip: bool
    meta: Dict[str, Any]


def _write_atomic(path: str, data: bytes, fsync: bool = True) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=d)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if fsync:
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        try:
            os.chmod(tmp, 0o600)
        except (OSError, NotImplementedError):
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _etag(data: bytes) -> str:
    return '"%s"' % hashlib.sha256(data).hexdigest()[:32]


def _read_meta(profile_dir: str) -> Dict[str, Any]:
    try:
        with open(os.path.join(profile_dir, META_NAME), "rb") as fh:
            m = json.loads(fh.read().decode("utf-8"))
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def _update_meta_locked(profile_dir: str, fsync: bool = True, **fields: Any) -> Dict[str, Any]:
    meta = _read_meta(profile_dir)
    meta.update(fields)
    _write_atomic(os.path.join(profile_dir, META_NAME),
                  json.dumps(meta, sort_keys=True).encode("utf-8"), fsync=fsync)
    return meta


def _update_meta(profile_dir: str, fsync: bool = True, **fields: Any) -> Dict[str, Any]:
    with _META_LOCK:
        return _update_meta_locked(profile_dir, fsync=fsync, **fields)


def _playlist_safe(data: bytes, allow_public_direct_urls: bool = True) -> bool:
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        if _ALLOWED_KODIPROP_RE.match(line):
            continue
        lowered = line.lower()
        if line.startswith(b"#KODIPROP:") and (
            b"license_key=" in lowered or b"drm_legacy=" in lowered
        ):
            # Sólo se permiten las variantes locales/ClearKey allowlisted.
            return False
        if line.startswith(b"#EXTINF"):
            if _HARD_SECRET_RE.search(line):
                return False
            continue
        if _SECRET_RE.search(line):
            return False
        if line.startswith(b"#"):
            continue
        if _LOCAL_URL.match(line):
            continue
        if allow_public_direct_urls and _PUBLIC_URL_RE.match(line):
            try:
                from urllib.parse import urlsplit
                parsed = urlsplit(line.decode("utf-8", errors="strict"))
                if parsed.username is not None or parsed.password is not None:
                    return False
                if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                    return False
            except (UnicodeDecodeError, ValueError):
                return False
            continue
        return False
    return True


def _session_presence_flags(profile_dir: str) -> Dict[str, bool]:
    return {
        meta_key: os.path.isfile(os.path.join(profile_dir, filename))
        for meta_key, filename in _PLAYLIST_PRESENCE_DEPS
    }


def save_playlist_snapshot(
    profile_dir: str,
    m3u_bytes: bytes,
    port: int,
    channel_count: int = 0,
    fsync: bool = True,
    app_version: str = "",
) -> bool:
    """Persist the local playlist. Refuses payloads with non-local URLs or secrets."""
    data = bytes(m3u_bytes or b"")
    if not data or not _playlist_safe(data):
        return False
    try:
        presence = _session_presence_flags(profile_dir)
        with _META_LOCK:
            _write_atomic(os.path.join(profile_dir, PLAYLIST_NAME), data, fsync=fsync)
            _update_meta_locked(
                profile_dir,
                fsync=fsync,
                saved_at=time.time(),
                etag_m3u=_etag(data),
                channel_count=int(channel_count or 0),
                port=int(port or 0),
                app_version=str(app_version or ""),
                **presence,
            )
        return True
    except OSError:
        return False


def invalidate_playlist_snapshot(profile_dir: str, fsync: bool = False) -> None:
    with _META_LOCK:
        try:
            os.unlink(os.path.join(profile_dir, PLAYLIST_NAME))
        except (FileNotFoundError, OSError):
            pass
        meta = _read_meta(profile_dir)
        changed = False
        for k in (
            "saved_at",
            "etag_m3u",
            "channel_count",
            "port",
            "app_version",
            "has_disney_session",
            "has_dgo_session",
            "has_dgo_device_creds",
        ):
            if k in meta:
                meta.pop(k, None)
                changed = True
        if changed and os.path.isdir(profile_dir):
            _write_atomic(
                os.path.join(profile_dir, META_NAME),
                json.dumps(meta, sort_keys=True).encode("utf-8"),
                fsync=fsync,
            )


def load_playlist_snapshot(
    profile_dir: str,
    expected_port: Optional[int] = None,
    max_age_s: float = 86400,
    expected_version: str = "",
) -> Optional[Snapshot]:
    try:
        with open(os.path.join(profile_dir, PLAYLIST_NAME), "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    meta = _read_meta(profile_dir)
    saved = float(meta.get("saved_at") or 0)
    if not data or not saved or (max_age_s is not None and time.time() - saved > max_age_s):
        return None
    for dep_name in _PLAYLIST_MTIME_DEPS:
        dep_file = os.path.join(profile_dir, dep_name)
        try:
            if os.path.getmtime(dep_file) > saved:
                return None
        except OSError:
            pass
    for meta_key, filename in _PLAYLIST_PRESENCE_DEPS:
        exists_now = os.path.isfile(os.path.join(profile_dir, filename))
        recorded = meta.get(meta_key)
        if recorded is not None and bool(recorded) != exists_now:
            return None
    if expected_port is not None and int(meta.get("port") or 0) != int(expected_port):
        return None
    if expected_version and str(meta.get("app_version") or "") != str(expected_version):
        return None
    if meta.get("etag_m3u") and meta["etag_m3u"] != _etag(data):
        return None
    return Snapshot(data, str(meta.get("etag_m3u") or _etag(data)), saved, False, meta)


def save_epg_snapshot(profile_dir: str, epg_bytes_or_gz: bytes, is_gzip: bool = False,
                      program_count: int = 0, fsync: bool = True) -> bool:
    data = bytes(epg_bytes_or_gz or b"")
    if not data:
        return False
    try:
        gz = data if is_gzip else gzip.compress(data, 6)
        with _META_LOCK:
            _write_atomic(os.path.join(profile_dir, EPG_NAME), gz, fsync=fsync)
            _update_meta_locked(profile_dir, fsync=fsync, epg_saved_at=time.time(), etag_epg=_etag(gz),
                                program_count=int(program_count or 0))
        return True
    except OSError:
        return False


def update_epg_snapshot_meta(
    profile_dir: str,
    *,
    etag_epg: str = "",
    saved_at: Optional[float] = None,
    program_count: int = 0,
    fsync: bool = False,
) -> bool:
    """Actualiza sólo prewarm_meta.json tras persistir un EPG real en disco."""
    try:
        fields: Dict[str, Any] = {
            "epg_saved_at": float(saved_at if saved_at is not None else time.time()),
            "program_count": int(program_count or 0),
        }
        if etag_epg:
            fields["etag_epg"] = str(etag_epg)
        _update_meta(profile_dir, fsync=fsync, **fields)
        return True
    except OSError:
        return False


def get_epg_saved_at(profile_dir: str) -> float:
    """Lee únicamente epg_saved_at de prewarm_meta.json sin abrir ni hashear epg.xml.gz."""
    try:
        return float(_read_meta(profile_dir).get("epg_saved_at") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def load_epg_snapshot(profile_dir: str, max_age_s: float = 172800) -> Optional[Snapshot]:
    try:
        with open(os.path.join(profile_dir, EPG_NAME), "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    meta = _read_meta(profile_dir)
    saved = float(meta.get("epg_saved_at") or 0)
    if not data or not saved or (max_age_s is not None and time.time() - saved > max_age_s):
        return None
    if meta.get("etag_epg") and meta["etag_epg"] != _etag(data):
        return None
    return Snapshot(data, str(meta.get("etag_epg") or _etag(data)), saved, True, meta)
