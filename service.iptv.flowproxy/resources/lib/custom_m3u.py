"""Lista M3U externa genérica opt-in (2 slots) para FlowProxy.

No contiene URLs externas ni proveedores preconfigurados: el usuario define
las URLs en los ajustes del add-on.  El parseo es una función pura y el
gestor descarga en segundo plano (single-flight por slot, daemon thread) sin
bloquear nunca el arranque ni ``/playlist.m3u``.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .fs_utils import atomic_replace_file
from .utils import (
    create_verified_ssl_context,
    get_addon_profile_dir,
    get_addon_setting,
    log_info,
    log_warn,
)

USER_AGENT = "FlowProxy/2.0 (CustomM3U; stdlib)"
DOWNLOAD_TIMEOUT_SECONDS = 8.0
ERROR_COOLDOWN_SECONDS = 300.0
DEFAULT_START_CHNO = 9000
_CHUNK_SIZE = 16384

_SLOT_DEFAULTS: Dict[int, Dict[str, str]] = {
    1: {
        "enable_key": "enable_custom_m3u_1",
        "url_key": "custom_m3u_1_url",
        "group_key": "custom_m3u_1_group",
        "group_default": "EXTERNA 1",
    },
    2: {
        "enable_key": "enable_custom_m3u_2",
        "url_key": "custom_m3u_2_url",
        "group_key": "custom_m3u_2_group",
        "group_default": "EXTERNA 2",
    },
}

_ATTR_RE = re.compile(r"([A-Za-z0-9_\-:]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_LOGO_ATTR_RE = re.compile(r"\s+tvg-logo=\"[^\"]*\"")


def _sanitize_value(value: Any) -> str:
    """Elimina comillas y CR/LF y colapsa espacios para atributos M3U."""
    text = str(value or "")
    text = re.sub(r'["\'\r\n\t]+', " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _split_extinf_body(line: str) -> Tuple[str, str]:
    """Separa atributos y nombre visible de una línea ``#EXTINF``."""
    body = line[len("#EXTINF"):] if line[:7].upper() == "#EXTINF" else line
    body = body.lstrip()
    if body.startswith(":"):
        body = body[1:]
    quote = ""
    for idx, ch in enumerate(body):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ('"', "'"):
            quote = ch
            continue
        if ch == ",":
            return body[:idx], body[idx + 1:]
    return body, ""


def _parse_extinf_attrs(attrs_text: str) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    for match in _ATTR_RE.finditer(attrs_text):
        key = (match.group(1) or "").strip().lower()
        value = match.group(2) if match.group(2) is not None else match.group(3)
        if not key:
            continue
        attrs[key] = (value or "").strip()
    return attrs


def parse_and_sanitize_custom_m3u(
    raw_text: str,
    group_name: str,
    *,
    local_logos_only: bool = False,
    start_chno: int = DEFAULT_START_CHNO,
) -> Tuple[List[str], int]:
    """Parsea un M3U externo y devuelve (líneas sanitizadas, cantidad).

    Sólo acepta pares ``#EXTINF`` + URL ``http(s)://``.  Se descartan por
    completo ``#KODIPROP``, ``#EXTVLCOPT`` y cualquier otra directiva del M3U
    externo.  Deduplica por URL exacta y por nombre normalizado.
    """
    safe_group = _sanitize_value(group_name)
    try:
        chno = int(start_chno)
    except (TypeError, ValueError):
        chno = DEFAULT_START_CHNO

    lines: List[str] = []
    seen_urls = set()
    seen_names = set()
    count = 0
    pending: Optional[str] = None

    def _flush_pending_invalid() -> None:
        nonlocal pending
        pending = None

    for raw_line in str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw_line.strip().lstrip("\ufeff")
        if not line:
            continue
        upper = line.upper()
        if upper.startswith("#EXTINF"):
            # Rechazar CR/LF embebidos en atributos: ya fueron separados en
            # líneas, por lo que cualquier comilla abierta invalida el par.
            attrs_part, _name_part = _split_extinf_body(line)
            if attrs_part.count('"') % 2 != 0:
                pending = None
                continue
            pending = line
            continue
        if line.startswith("#"):
            # Ignorar #EXTM3U, #KODIPROP, #EXTVLCOPT y cualquier directiva.
            continue
        if pending is None:
            continue
        extinf_line = pending
        pending = None
        url = line
        if any(ch in url for ch in ("\r", "\n")):
            continue
        if not (url.lower().startswith("http://") or url.lower().startswith("https://")):
            continue

        attrs_part, name_part = _split_extinf_body(extinf_line)
        attrs = _parse_extinf_attrs(attrs_part)
        for attr_val in attrs.values():
            if "\r" in attr_val or "\n" in attr_val:
                attrs = {}
                break
        tvg_id = _sanitize_value(attrs.get("tvg-id", ""))
        tvg_name = _sanitize_value(attrs.get("tvg-name", ""))
        tvg_logo = _sanitize_value(attrs.get("tvg-logo", ""))
        display_name = re.sub(r"\s+", " ", str(name_part or "")).strip()
        if not display_name:
            display_name = tvg_name
        if not display_name:
            display_name = "Canal"
        if not tvg_name:
            tvg_name = display_name

        norm_name = re.sub(r"\s+", " ", display_name).strip().lower()
        if url in seen_urls or norm_name in seen_names:
            continue
        seen_urls.add(url)
        seen_names.add(norm_name)

        attrs_out = [
            f'tvg-id="{tvg_id}"',
            f'tvg-name="{_sanitize_value(tvg_name)}"',
            f'tvg-chno="{chno}"',
        ]
        if tvg_logo and not local_logos_only:
            attrs_out.append(f'tvg-logo="{_sanitize_value(tvg_logo)}"')
        attrs_out.append(f'group-title="{safe_group}"')
        lines.append(f"#EXTINF:-1 {' '.join(attrs_out)},{display_name}")
        lines.append(url)
        count += 1
        chno += 1

    _flush_pending_invalid()
    return lines, count


def _is_http_url(url: str) -> bool:
    text = str(url or "").strip()
    if not text or any(ch in text for ch in ("\r", "\n")):
        return False
    return text.lower().startswith("http://") or text.lower().startswith("https://")


def _url_hash(url: str) -> str:
    return hashlib.sha256(str(url or "").encode("utf-8")).hexdigest()


def _host_only(url: str) -> str:
    try:
        return str(urllib.parse.urlsplit(str(url or "")).hostname or "")
    except ValueError:
        return ""


class CustomM3uManager:
    """Gestor de 2 slots M3U externos con descarga asíncrona y caché en disco."""

    def __init__(
        self,
        profile_dir: Optional[Path] = None,
        max_bytes: int = 2 * 1024 * 1024,
        ttl_seconds: float = 21600.0,
    ) -> None:
        self.profile_dir = Path(profile_dir) if profile_dir is not None else None
        self.max_bytes = max(0, int(max_bytes))
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.RLock()
        self._inflight: set = set()
        self._threads: Dict[int, threading.Thread] = {}
        self._last_error: Dict[int, str] = {}
        self._error_state: Dict[int, Tuple[str, float]] = {}

    def _profile_dir(self) -> Path:
        if self.profile_dir is not None:
            return self.profile_dir
        return get_addon_profile_dir()

    def _m3u_path(self, slot: int) -> Path:
        return self._profile_dir() / f"custom_m3u_{slot}.m3u"

    def _meta_path(self, slot: int) -> Path:
        return self._profile_dir() / f"custom_m3u_{slot}.meta.json"

    def _read_slot_config(self, slot: int) -> Dict[str, Any]:
        defaults = _SLOT_DEFAULTS[slot]
        enabled_raw = get_addon_setting(defaults["enable_key"], "false")
        enabled = str(enabled_raw or "").strip().lower() in ("true", "1", "yes", "on")
        url = str(get_addon_setting(defaults["url_key"], "") or "").strip()
        group = str(get_addon_setting(defaults["group_key"], defaults["group_default"]) or "")
        group = _sanitize_value(group) or defaults["group_default"]
        return {"enabled": enabled, "url": url, "group": group}

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            if not path.is_file():
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError, TypeError):
            return None

    def _read_meta(self, slot: int) -> Optional[Dict[str, Any]]:
        return self._read_json(self._meta_path(slot))

    def _needs_refresh_locked(self, slot: int, cfg: Dict[str, Any]) -> bool:
        path = self._m3u_path(slot)
        if not path.is_file():
            return True
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return True
        meta = self._read_meta(slot)
        url_hash = _url_hash(cfg["url"])
        if meta is not None:
            if str(meta.get("url_hash") or "") != url_hash:
                return True
            if str(meta.get("group") or "") != cfg["group"]:
                return True
            try:
                saved_at = float(meta.get("saved_at") or mtime)
            except (TypeError, ValueError):
                saved_at = mtime
        else:
            saved_at = mtime
        age = max(0.0, time.time() - saved_at)
        return age >= self.ttl_seconds

    def _in_cooldown_locked(self, slot: int, url: str) -> bool:
        state = self._error_state.get(slot)
        if not state:
            return False
        err_hash, err_mono = state
        if err_hash != _url_hash(url):
            return False
        return (time.monotonic() - err_mono) < ERROR_COOLDOWN_SECONDS

    def _record_error(self, slot: int, url: str, reason: str) -> None:
        with self._lock:
            self._error_state[slot] = (_url_hash(url), time.monotonic())
            self._last_error[slot] = reason

    def refresh_async(self, force: bool = False) -> bool:
        """Programa descargas en hilos daemon; nunca bloquea ni hace red aquí."""
        scheduled = False
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            if not cfg["enabled"] or not _is_http_url(cfg["url"]):
                continue
            with self._lock:
                if slot in self._inflight:
                    continue
                if self._in_cooldown_locked(slot, cfg["url"]):
                    continue
                if not force and not self._needs_refresh_locked(slot, cfg):
                    continue
                self._inflight.add(slot)
                thread = threading.Thread(
                    target=self._worker_slot,
                    args=(slot, cfg["url"], cfg["group"]),
                    name=f"flow-custom-m3u-{slot}",
                    daemon=True,
                )
                self._threads[slot] = thread
            try:
                thread.start()
                scheduled = True
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self._inflight.discard(slot)
                    self._threads.pop(slot, None)
                self._record_error(slot, cfg["url"], f"thread:{type(exc).__name__}")
        return scheduled

    def start(self) -> bool:
        """Alias explícito para arrancar la actualización en segundo plano."""
        return self.refresh_async()

    def _worker_slot(self, slot: int, url: str, group: str) -> None:
        try:
            count = self._download_slot(slot, url, group)
            log_info(f"custom_m3u slot {slot} actualizado ({count} canales)")
            with self._lock:
                self._error_state.pop(slot, None)
                self._last_error.pop(slot, None)
        except Exception as exc:  # noqa: BLE001
            self._record_error(slot, url, type(exc).__name__)
            log_warn(f"custom_m3u slot {slot} error: {type(exc).__name__}")
        finally:
            with self._lock:
                self._inflight.discard(slot)
                self._threads.pop(slot, None)

    def wait_for_idle(self, timeout: float = 5.0) -> bool:
        """Espera (sólo para tests/diagnóstico) a que terminen los hilos activos."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            with self._lock:
                threads = list(self._threads.values())
            if not threads:
                return True
            for thread in threads:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                thread.join(timeout=remaining)
            with self._lock:
                if not any(t.is_alive() for t in self._threads.values()):
                    return True

    def _fetch_text(self, url: str) -> str:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
        )
        ctx = create_verified_ssl_context()
        try:
            resp = urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT_SECONDS, context=ctx)
        except TypeError:
            resp = urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT_SECONDS)
        try:
            headers = getattr(resp, "headers", None)
            content_encoding = ""
            if headers is not None:
                content_encoding = str(
                    headers.get("Content-Encoding") or headers.get("content-encoding") or ""
                ).lower()
            chunks: List[bytes] = []
            total = 0
            while True:
                try:
                    chunk = resp.read(_CHUNK_SIZE)
                except TypeError:
                    chunk = resp.read()
                    if chunk:
                        total += len(chunk)
                        if total > self.max_bytes:
                            raise ValueError("custom_m3u_too_large")
                        chunks.append(bytes(chunk))
                    break
                if not chunk:
                    break
                total += len(chunk)
                if total > self.max_bytes:
                    raise ValueError("custom_m3u_too_large")
                chunks.append(bytes(chunk))
        finally:
            close_fn = getattr(resp, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:  # noqa: BLE001
                    pass
        raw = b"".join(chunks)
        if raw[:2] == b"\x1f\x8b" or "gzip" in content_encoding:
            try:
                raw = gzip.decompress(raw)
            except (OSError, EOFError):
                raise ValueError("custom_m3u_gzip_invalid")
            if len(raw) > self.max_bytes:
                raise ValueError("custom_m3u_too_large")
        return raw.decode("utf-8-sig", errors="replace")

    def _download_slot(self, slot: int, url: str, group: str) -> int:
        raw_text = self._fetch_text(url)
        lines, count = parse_and_sanitize_custom_m3u(
            raw_text,
            group,
            local_logos_only=False,
            start_chno=DEFAULT_START_CHNO,
        )
        if count <= 0 or not lines:
            raise ValueError("custom_m3u_empty")
        profile = self._profile_dir()
        profile.mkdir(parents=True, exist_ok=True)
        m3u_path = self._m3u_path(slot)
        meta_path = self._meta_path(slot)
        suffix = f".tmp-{os.getpid()}-{threading.get_ident()}"
        tmp_m3u = profile / f".{m3u_path.name}{suffix}"
        tmp_meta = profile / f".{meta_path.name}{suffix}"
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        meta = {
            "url_hash": _url_hash(url),
            "host": _host_only(url),
            "group": group,
            "count": count,
            "saved_at": time.time(),
        }
        meta_payload = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            with open(tmp_m3u, "wb") as fh:
                fh.write(payload)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            with open(tmp_meta, "wb") as fh:
                fh.write(meta_payload)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            atomic_replace_file(tmp_m3u, m3u_path)
            tmp_m3u = None  # type: ignore[assignment]
            atomic_replace_file(tmp_meta, meta_path)
            tmp_meta = None  # type: ignore[assignment]
        finally:
            for tmp_file in (tmp_m3u, tmp_meta):
                if tmp_file is None:
                    continue
                try:
                    if tmp_file.exists():
                        tmp_file.unlink()
                except OSError:
                    pass
        return count

    def _read_slot_lines(self, slot: int, local_logos_only: bool = False) -> List[str]:
        path = self._m3u_path(slot)
        try:
            if not path.is_file():
                return []
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        out: List[str] = []
        for line in text.splitlines():
            if not line:
                continue
            if local_logos_only and line.upper().startswith("#EXTINF"):
                line = _LOGO_ATTR_RE.sub("", line)
            out.append(line)
        return out

    def get_m3u_lines(self, local_logos_only: bool = False) -> List[str]:
        """Devuelve líneas cacheadas (nunca hace red) y programa refresco async."""
        try:
            self.refresh_async()
        except Exception:  # noqa: BLE001
            pass
        lines: List[str] = []
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            if not cfg["enabled"] or not _is_http_url(cfg["url"]):
                continue
            lines.extend(self._read_slot_lines(slot, local_logos_only=local_logos_only))
        return lines

    def get_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        total = 0
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            count = 0
            if cfg["enabled"] and _is_http_url(cfg["url"]):
                count = sum(
                    1
                    for line in self._read_slot_lines(slot)
                    if line.upper().startswith("#EXTINF")
                )
            counts[f"custom_m3u_{slot}"] = count
            counts[f"slot{slot}"] = count
            total += count
        counts["total"] = total
        return counts

    def get_status(self) -> Dict[str, Any]:
        """Diagnóstico saneado: sólo host, enabled, count y age (sin URL completa)."""
        slots: Dict[str, Any] = {}
        any_enabled = False
        total = 0
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            enabled = bool(cfg["enabled"])
            configured = bool(cfg["url"])
            any_enabled = any_enabled or (enabled and configured)
            count = 0
            age: Optional[int] = None
            if enabled and _is_http_url(cfg["url"]):
                lines = self._read_slot_lines(slot)
                count = sum(1 for line in lines if line.upper().startswith("#EXTINF"))
                if lines:
                    meta = self._read_meta(slot)
                    saved_at: Optional[float] = None
                    if meta is not None:
                        try:
                            saved_at = float(meta.get("saved_at") or 0.0)
                        except (TypeError, ValueError):
                            saved_at = None
                    if not saved_at:
                        try:
                            saved_at = self._m3u_path(slot).stat().st_mtime
                        except OSError:
                            saved_at = None
                    if saved_at:
                        age = max(0, int(time.time() - saved_at))
            with self._lock:
                inflight = slot in self._inflight
                last_error = str(self._last_error.get(slot) or "")
            total += count
            slots[str(slot)] = {
                "enabled": enabled,
                "configured": configured,
                "host": _host_only(cfg["url"]) if configured else "",
                "count": count,
                "age": age,
                "age_seconds": age,
                "inflight": inflight,
                "error": last_error,
            }
        return {"enabled": any_enabled, "count": total, "slots": slots}
