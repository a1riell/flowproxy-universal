"""Lista M3U externa genérica opt-in (2 slots) para FlowProxy.

No contiene URLs externas ni proveedores preconfigurados: el usuario define
las URLs en los ajustes del add-on.  El parseo es una función pura y el
gestor descarga en segundo plano (single-flight por slot, daemon thread) sin
bloquear nunca el arranque ni ``/playlist.m3u``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import zlib

from . import fs_utils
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
_CHUNK_SIZE = 64 * 1024
_GZIP_CHUNK_LIMIT = 64 * 1024
_MAX_REDIRECTS = 5
_STDLIB_URLOPEN = urllib.request.urlopen


def _is_blocked_ip(addr: "ipaddress._BaseAddress") -> bool:
    """True para IPs loopback/privadas/link-local/reservadas/multicast."""
    ip_obj = addr
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        ip_obj = mapped
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or getattr(ip_obj, "is_site_local", False)
    )


def _validate_fetch_url(url: str, *, allow_dns_failure: bool = False) -> None:
    """Bloquea SSRF (esquemas no http(s), localhost, IPs internas y metadata)."""
    raw = str(url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n")):
        raise ValueError("custom_m3u_url_invalid")
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        raise ValueError("custom_m3u_url_invalid")
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("custom_m3u_url_scheme")
    host = parsed.hostname
    if not host:
        raise ValueError("custom_m3u_url_invalid")
    host_norm = str(host).rstrip(".").lower()
    if host_norm == "localhost" or host_norm.endswith(".localhost"):
        raise ValueError("custom_m3u_url_blocked")

    literal_host = host_norm.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(literal_host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_blocked_ip(ip_obj):
            raise ValueError("custom_m3u_url_blocked")
        return

    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    try:
        infos = socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )
    except (socket.gaierror, OSError):
        if allow_dns_failure:
            return
        raise ValueError("custom_m3u_url_unresolvable")
    if not infos:
        if allow_dns_failure:
            return
        raise ValueError("custom_m3u_url_unresolvable")
    for info in infos:
        try:
            addr_text = str(info[4][0]).split("%", 1)[0]
            resolved = ipaddress.ip_address(addr_text)
        except (IndexError, TypeError, ValueError):
            raise ValueError("custom_m3u_url_blocked")
        if _is_blocked_ip(resolved):
            raise ValueError("custom_m3u_url_blocked")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Handler de redirecciones con tope de 5 saltos y validación SSRF."""

    max_redirections = _MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_fetch_url(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


def _decompress_gzip_bounded(
    raw: bytes, max_bytes: int, chunk_limit: int = _GZIP_CHUNK_LIMIT
) -> bytes:
    """Descomprime gzip de forma incremental acotando la salida a ``max_bytes``."""
    limit = max(0, int(max_bytes))
    step = max(1, int(chunk_limit))
    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out_parts: List[bytes] = []
        total = 0
        pending = raw
        while pending:
            out = decomp.decompress(pending, step)
            if out:
                total += len(out)
                if total > limit:
                    raise ValueError("custom_m3u_too_large")
                out_parts.append(out)
            if decomp.eof:
                break
            new_pending = decomp.unconsumed_tail
            if new_pending == pending and not out:
                break
            pending = new_pending
        flushed = decomp.flush()
        if flushed:
            total += len(flushed)
            if total > limit:
                raise ValueError("custom_m3u_too_large")
            out_parts.append(flushed)
        if not decomp.eof:
            raise ValueError("custom_m3u_gzip_invalid")
        return b"".join(out_parts)
    except ValueError:
        raise
    except (zlib.error, EOFError):
        raise ValueError("custom_m3u_gzip_invalid")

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
        on_slot_updated: Optional[Callable[[int, int, int], Any]] = None,
    ) -> None:
        self.profile_dir = Path(profile_dir) if profile_dir is not None else None
        self.max_bytes = max(0, int(max_bytes))
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.RLock()
        self._inflight: set = set()
        self._threads: Dict[int, threading.Thread] = {}
        self._last_error: Dict[int, str] = {}
        self._error_state: Dict[int, Tuple[str, float]] = {}
        self._lines_cache: Dict[
            Tuple[int, int, int, bool, str], Tuple[List[str], str, int]
        ] = {}
        self._count_cache: Dict[int, Tuple[Tuple[int, int], int]] = {}
        self._last_download_hash: Dict[int, str] = {}
        self._on_slot_updated = on_slot_updated
        self._stop_event = threading.Event()

    def set_on_slot_updated(
        self, callback: Optional[Callable[[int, int, int], Any]]
    ) -> None:
        with self._lock:
            self._on_slot_updated = callback

    def on_slot_updated(self, slot: int, count: int, prev_count: int) -> None:
        """Notifica cambio de slot fuera del lock del gestor."""
        with self._lock:
            callback = self._on_slot_updated
        if not callable(callback):
            return
        try:
            callback(int(slot), int(count), int(prev_count))
        except Exception as exc:  # noqa: BLE001
            log_warn(f"callback custom_m3u slot {slot} falló: {type(exc).__name__}")

    def stop(self) -> None:
        """Señaliza aborto cooperativo a descargas en curso."""
        self._stop_event.set()

    def _is_stopped(self, stop_event: Optional[threading.Event] = None) -> bool:
        if self._stop_event.is_set():
            return True
        return bool(stop_event is not None and stop_event.is_set())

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

    def refresh_async(
        self, force: bool = False, stop_event: Optional[threading.Event] = None
    ) -> bool:
        """Programa descargas en hilos daemon; nunca bloquea ni hace red aquí."""
        scheduled = False
        for slot in (1, 2):
            # Chequeo temprano de single-flight antes de leer settings/cfg.
            with self._lock:
                if slot in self._inflight:
                    continue
            if self._is_stopped(stop_event):
                continue
            cfg = self._read_slot_config(slot)
            if not cfg["enabled"] or not _is_http_url(cfg["url"]):
                continue
            with self._lock:
                if slot in self._inflight:
                    continue
                if self._is_stopped(stop_event):
                    continue
                if self._in_cooldown_locked(slot, cfg["url"]):
                    continue
                if not force and not self._needs_refresh_locked(slot, cfg):
                    continue
                self._inflight.add(slot)
                thread = threading.Thread(
                    target=self._worker_slot,
                    args=(slot, cfg["url"], cfg["group"], stop_event),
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

    def start(self, stop_event: Optional[threading.Event] = None) -> bool:
        """Alias explícito para arrancar la actualización en segundo plano."""
        return self.refresh_async(stop_event=stop_event)

    def _slot_content_hash(self, slot: int) -> str:
        path = self._m3u_path(slot)
        try:
            if not path.is_file():
                return ""
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return ""

    def _worker_slot(
        self,
        slot: int,
        url: str,
        group: str,
        stop_event: Optional[threading.Event] = None,
    ) -> None:
        prev_count = self._slot_count_fast(slot)
        prev_hash = self._slot_content_hash(slot)
        count = prev_count
        changed = False
        try:
            if stop_event is None:
                count = self._download_slot(slot, url, group)
            else:
                try:
                    count = self._download_slot(
                        slot, url, group, stop_event=stop_event
                    )
                except TypeError:
                    count = self._download_slot(slot, url, group)
            with self._lock:
                new_hash = self._last_download_hash.pop(slot, None)
            if new_hash is None:
                new_hash = self._slot_content_hash(slot)
            changed = (new_hash != prev_hash) or (count != prev_count)
            log_info(f"custom_m3u slot {slot} actualizado ({count} canales)")
            with self._lock:
                self._error_state.pop(slot, None)
                self._last_error.pop(slot, None)
        except Exception as exc:  # noqa: BLE001
            if str(exc) == "custom_m3u_stopped":
                log_info(f"custom_m3u slot {slot} detenido")
            else:
                self._record_error(slot, url, type(exc).__name__)
                log_warn(f"custom_m3u slot {slot} error: {type(exc).__name__}")
        finally:
            with self._lock:
                self._inflight.discard(slot)
                self._threads.pop(slot, None)
        if changed:
            self.on_slot_updated(slot, count, prev_count)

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

    def _fetch_text(
        self, url: str, stop_event: Optional[threading.Event] = None
    ) -> str:
        if self._is_stopped(stop_event):
            raise ValueError("custom_m3u_stopped")
        mocked_urlopen = urllib.request.urlopen is not _STDLIB_URLOPEN
        _validate_fetch_url(url, allow_dns_failure=mocked_urlopen)
        if self._is_stopped(stop_event):
            raise ValueError("custom_m3u_stopped")
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
        )
        ctx = create_verified_ssl_context()
        if mocked_urlopen:
            resp = urllib.request.urlopen(
                req, timeout=DOWNLOAD_TIMEOUT_SECONDS, context=ctx
            )
        else:
            opener = urllib.request.build_opener(
                _SafeRedirectHandler(),
                urllib.request.HTTPSHandler(context=ctx),
            )
            resp = opener.open(req, timeout=DOWNLOAD_TIMEOUT_SECONDS)
        try:
            if self._is_stopped(stop_event):
                raise ValueError("custom_m3u_stopped")
            headers = getattr(resp, "headers", None)
            content_encoding = ""
            if headers is not None:
                content_encoding = str(
                    headers.get("Content-Encoding")
                    or headers.get("content-encoding")
                    or ""
                ).lower()
            chunks: List[bytes] = []
            total = 0
            while True:
                if self._is_stopped(stop_event):
                    raise ValueError("custom_m3u_stopped")
                try:
                    chunk = resp.read(_CHUNK_SIZE)
                except TypeError:
                    chunk = resp.read()
                    if chunk:
                        if self._is_stopped(stop_event):
                            raise ValueError("custom_m3u_stopped")
                        total += len(chunk)
                        if total > self.max_bytes:
                            raise ValueError("custom_m3u_too_large")
                        chunks.append(bytes(chunk))
                    break
                if not chunk:
                    break
                if self._is_stopped(stop_event):
                    raise ValueError("custom_m3u_stopped")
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
            raw = _decompress_gzip_bounded(raw, self.max_bytes, _GZIP_CHUNK_LIMIT)
        return raw.decode("utf-8-sig", errors="replace")

    def _download_slot(
        self,
        slot: int,
        url: str,
        group: str,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        raw_text = self._fetch_text(url, stop_event=stop_event)
        start_chno = DEFAULT_START_CHNO + (int(slot) - 1) * 1000
        lines, count = parse_and_sanitize_custom_m3u(
            raw_text,
            group,
            local_logos_only=False,
            start_chno=start_chno,
        )
        if count <= 0 or not lines:
            raise ValueError("custom_m3u_empty")
        profile = self._profile_dir()
        profile.mkdir(parents=True, exist_ok=True)
        m3u_path = self._m3u_path(slot)
        meta_path = self._meta_path(slot)
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        payload_hash = hashlib.sha256(payload).hexdigest()
        meta = {
            "url_hash": _url_hash(url),
            "host": _host_only(url),
            "group": group,
            "count": count,
            "saved_at": time.time(),
            "sha256": payload_hash,
        }
        meta_payload = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        fs_utils.atomic_write_bytes(m3u_path, payload, fsync=True)
        fs_utils.atomic_write_bytes(meta_path, meta_payload, fsync=True)
        try:
            st = m3u_path.stat()
            mtime_ns = int(st.st_mtime_ns)
            size = int(st.st_size)
            lines_sha = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
            with self._lock:
                for key in list(self._lines_cache.keys()):
                    if key[0] == slot and (key[1], key[2]) != (mtime_ns, size):
                        self._lines_cache.pop(key, None)
                self._lines_cache[(slot, mtime_ns, size, False, str(group))] = (
                    list(lines),
                    lines_sha,
                    count,
                )
                self._count_cache[slot] = ((mtime_ns, size), count)
                self._last_download_hash[slot] = payload_hash
        except OSError:
            with self._lock:
                self._last_download_hash[slot] = payload_hash
        return count

    def _read_slot_lines_cached(
        self, slot: int, local_logos_only: bool = False, group_name: str = ""
    ) -> Tuple[List[str], str, int]:
        path = self._m3u_path(slot)
        try:
            st = path.stat()
        except OSError:
            with self._lock:
                for old_key in list(self._lines_cache.keys()):
                    if old_key[0] == slot:
                        self._lines_cache.pop(old_key, None)
                self._count_cache.pop(slot, None)
            return [], "", 0
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
        key = (slot, mtime_ns, size, bool(local_logos_only), str(group_name or ""))
        with self._lock:
            cached = self._lines_cache.get(key)
            if cached is not None:
                lines_c, sha_c, count_c = cached
                return list(lines_c), sha_c, count_c
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return [], "", 0
        out: List[str] = []
        for line in text.splitlines():
            if not line:
                continue
            if local_logos_only and line.upper().startswith("#EXTINF"):
                line = _LOGO_ATTR_RE.sub("", line)
            out.append(line)
        sha = hashlib.sha256("\n".join(out).encode("utf-8")).hexdigest()
        count = sum(1 for line in out if line.upper().startswith("#EXTINF"))
        with self._lock:
            for old_key in list(self._lines_cache.keys()):
                if old_key[0] == slot and (old_key[1], old_key[2]) != (mtime_ns, size):
                    self._lines_cache.pop(old_key, None)
            self._lines_cache[key] = (list(out), sha, count)
            self._count_cache[slot] = ((mtime_ns, size), count)
        return out, sha, count

    def _slot_count_fast(self, slot: int) -> int:
        """Cuenta canales sin releer .m3u completo (caché RAM o meta.json)."""
        path = self._m3u_path(slot)
        try:
            st = path.stat()
        except OSError:
            with self._lock:
                self._count_cache.pop(slot, None)
            return 0
        stat_key = (int(st.st_mtime_ns), int(st.st_size))
        with self._lock:
            cached = self._count_cache.get(slot)
            if cached is not None and cached[0] == stat_key:
                return int(cached[1])
            for key, value in self._lines_cache.items():
                if key[0] == slot and key[1] == stat_key[0] and key[2] == stat_key[1]:
                    self._count_cache[slot] = (stat_key, int(value[2]))
                    return int(value[2])
        meta = self._read_meta(slot)
        if meta is not None:
            try:
                meta_count = int(meta.get("count"))
            except (TypeError, ValueError):
                meta_count = -1
            if meta_count >= 0:
                with self._lock:
                    self._count_cache[slot] = (stat_key, meta_count)
                return meta_count
        _, _, count = self._read_slot_lines_cached(slot, False, "")
        return count

    def _read_slot_lines(self, slot: int, local_logos_only: bool = False) -> List[str]:
        lines, _, _ = self._read_slot_lines_cached(slot, local_logos_only, "")
        return lines

    def get_m3u_info(
        self, local_logos_only: bool = False
    ) -> Tuple[List[str], int, str]:
        """Devuelve (líneas, cantidad, sha256) usando caché en memoria."""
        try:
            self.refresh_async()
        except Exception:  # noqa: BLE001
            pass
        lines: List[str] = []
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            if not cfg["enabled"] or not _is_http_url(cfg["url"]):
                continue
            slot_lines, _, _ = self._read_slot_lines_cached(
                slot, local_logos_only, cfg["group"]
            )
            lines.extend(slot_lines)
        count = sum(1 for line in lines if line.upper().startswith("#EXTINF"))
        sha = (
            hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
            if lines
            else ""
        )
        return lines, count, sha

    def get_m3u_signature(
        self, local_logos_only: bool = False
    ) -> Tuple[int, str]:
        _, count, sha = self.get_m3u_info(local_logos_only=local_logos_only)
        return count, sha[:16]

    def get_m3u_lines(self, local_logos_only: bool = False) -> List[str]:
        """Devuelve líneas cacheadas (nunca hace red) y programa refresco async."""
        lines, _, _ = self.get_m3u_info(local_logos_only=local_logos_only)
        return lines

    def get_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        total = 0
        for slot in (1, 2):
            cfg = self._read_slot_config(slot)
            count = 0
            if cfg["enabled"] and _is_http_url(cfg["url"]):
                count = self._slot_count_fast(slot)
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
                path = self._m3u_path(slot)
                try:
                    st = path.stat()
                    file_exists = True
                except OSError:
                    st = None
                    file_exists = False
                if file_exists:
                    count = self._slot_count_fast(slot)
                    meta = self._read_meta(slot)
                    saved_at: Optional[float] = None
                    if meta is not None:
                        try:
                            saved_at = float(meta.get("saved_at") or 0.0)
                        except (TypeError, ValueError):
                            saved_at = None
                    if not saved_at and st is not None:
                        saved_at = st.st_mtime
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
