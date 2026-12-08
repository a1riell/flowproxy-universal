"""
Resolver on-demand de canales [17] MAGMA (HLS sin DRM) para IPTV Flow Proxy.
Una sola responsabilidad: mapear slug `magma-*` -> URL HLS firmada efímera.
"""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import json
from pathlib import Path
import re
import ssl
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.parse

from .utils import (
    HttpKeepAlivePool,
    create_verified_ssl_context,
    get_addon_setting,
    log_warn,
)

MAGMA_GROUP_TITLE = '[17] MAGMA'
MAGMA_GEN_URL_TEMPLATE = 'http://tv.m3uts.xyz/stream/gen/{lava_id}'
MAGMA_GEN_USER_AGENT = 'Dalvik/2.1.0 (Linux; U; Android 11; Android TV Build/R)'
MAGMA_DEFAULT_DEVICE_ID = '3db485a932e81c10'
MAGMA_STREAM_USER_AGENT = 'Magma Player/10'
MAGMA_STREAM_HEADERS = (
    f'User-Agent={urllib.parse.quote(MAGMA_STREAM_USER_AGENT, safe="/")}'
    f'&X-App=ps&X-Version=10/1.0.9&X-Did={MAGMA_DEFAULT_DEVICE_ID}'
)
MAGMA_CACHE_TTL_SECONDS = 45.0
MAGMA_CACHE_MAX_ENTRIES = 128
MAGMA_REQUEST_TIMEOUT_SECONDS = 4.0
MAGMA_MAX_RESPONSE_BYTES = 4096
MAGMA_MAX_PLAYLIST_BYTES = 256 * 1024
MAGMA_BLOCKED_MARKERS = ("/videos/magma_playstore", "/videos/magma_expired")
MAGMA_ALLOWED_HOSTS = ("tvcluboficial.com", "m3uts.xyz")

_URI_ATTR_RE = re.compile(r'URI="([^"]+)"')
_BLOCKED_MARKER_RE = re.compile(
    "|".join(re.escape(marker) for marker in MAGMA_BLOCKED_MARKERS),
    re.IGNORECASE,
)
_RANGE_HEADER_RE = re.compile(r"^bytes=\d*-\d*$")
_DEFAULT_CHANNELS_PATH = Path(__file__).resolve().parent / "magma_channels.json"


class MagmaUnavailableError(RuntimeError):
    """Canal Magma sin stream válido en origen (expirado, bloqueado o vacío)."""

    def __init__(self, message: str = "", status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def is_allowed_magma_segment_url(url: str) -> bool:
    """Allowlist estricto SSRF para playlists y segmentos HLS de Magma."""
    if not isinstance(url, str) or not url or "\r" in url or "\n" in url or "\x00" in url:
        return False
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return False
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return False
    try:
        _ = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").strip().lower()
    if not host:
        return False
    return any(host == allowed or host.endswith(f".{allowed}") for allowed in MAGMA_ALLOWED_HOSTS)


def get_request_headers_dict() -> Dict[str, str]:
    """Cabeceras HTTP exigidas por el origen Magma para playlists y segmentos."""
    return {
        "User-Agent": MAGMA_STREAM_USER_AGENT,
        "X-App": "ps",
        "X-Version": "10/1.0.9",
        "X-Did": MAGMA_DEFAULT_DEVICE_ID,
    }


def _has_blocked_marker(text: str) -> bool:
    return bool(_BLOCKED_MARKER_RE.search(text))


class MagmaResolver:
    """Resuelve URLs firmadas de Magma con caché LRU TTL y single-flight por canal."""

    def __init__(
        self,
        channels_path: Optional[Path] = None,
        cache_ttl_seconds: float = MAGMA_CACHE_TTL_SECONDS,
        request_timeout: float = MAGMA_REQUEST_TIMEOUT_SECONDS,
        http_pool: Optional[HttpKeepAlivePool] = None,
    ) -> None:
        self.channels_path = Path(channels_path) if channels_path else _DEFAULT_CHANNELS_PATH
        self.enabled = get_addon_setting("magma_enabled", "true").strip().lower() not in ("false", "0", "no")
        self.cache_ttl = float(cache_ttl_seconds)
        self.request_timeout = float(request_timeout)
        self._channels: Dict[str, Dict[str, Any]] = {}
        self._enabled_channels: Dict[str, Dict[str, Any]] = {}
        self._channels_version = 1
        self._url_cache: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._inflight_locks: Dict[str, list] = {}
        self._inflight_guard = threading.Lock()
        self._segment_pool: Optional[HttpKeepAlivePool] = None
        self._owns_segment_pool = False
        if http_pool is None:
            self._http_pool = HttpKeepAlivePool(
                ssl_context=create_verified_ssl_context(),
                max_hosts=4,
                max_per_host=4,
                idle_ttl=25.0,
                default_max_redirects=0,
            )
            self._owns_pool = True
        else:
            self._http_pool = http_pool
            self._owns_pool = False
            if isinstance(http_pool, HttpKeepAlivePool):
                pool_ssl = getattr(http_pool, "ssl_context", None)
                if pool_ssl is None or getattr(pool_ssl, "verify_mode", ssl.CERT_NONE) == ssl.CERT_NONE:
                    self._segment_pool = HttpKeepAlivePool(
                        ssl_context=create_verified_ssl_context(),
                        max_hosts=4,
                        max_per_host=4,
                        idle_ttl=25.0,
                        default_max_redirects=0,
                    )
                    self._owns_segment_pool = True
        self.load_channels()

    def load_channels(self) -> int:
        """Carga magma_channels.json sin red; ante error deja catálogo vacío."""
        data: Dict[str, Dict[str, Any]] = {}
        try:
            with self.channels_path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
            if isinstance(raw, dict):
                data = {
                    str(k): v for k, v in raw.items() if isinstance(v, dict)
                }
            else:
                log_warn("magma_channels.json inválido: se esperaba un objeto")
        except (OSError, ValueError) as exc:
            log_warn(f"No se pudo cargar magma_channels.json: {exc}")
        self._channels = data
        self._enabled_channels = {
            slug: meta
            for slug, meta in data.items()
            if bool(meta.get("enabled", True)) and str(meta.get("lava_id") or "").strip()
        }
        self._channels_version += 1
        return len(data)

    def reload(self) -> int:
        """Relee magma_enabled, limpia la caché de URLs y recarga el catálogo."""
        self.enabled = get_addon_setting("magma_enabled", "true").strip().lower() not in (
            "false", "0", "no"
        )
        self.clear_cache()
        return self.load_channels()

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._url_cache.clear()

    def evict_cache(self, slug: str) -> None:
        """Elimina la URL firmada en caché para el slug indicado."""
        meta = self._channels.get(slug)
        lava_id = str((meta or {}).get("lava_id") or "").strip()
        if not lava_id:
            return
        with self._cache_lock:
            self._url_cache.pop(lava_id, None)

    def get_channels(self) -> Dict[str, Dict[str, Any]]:
        """Devuelve los canales habilitados con lava_id válido."""
        if not self.enabled:
            return {}
        return self._enabled_channels

    def get_logo_url(self, slug: str) -> Optional[str]:
        meta = self.get_channels().get(slug)
        if not meta:
            return None
        logo = meta.get("tvg_logo")
        if isinstance(logo, str) and logo.startswith("https://"):
            return logo
        return None

    def get_stream_headers(self) -> str:
        return MAGMA_STREAM_HEADERS

    @contextmanager
    def _lava_lock(self, lava_id: str):
        """Lock single-flight por lava_id con refcount."""
        with self._inflight_guard:
            entry = self._inflight_locks.get(lava_id)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._inflight_locks[lava_id] = entry
            entry[1] += 1
        lock = entry[0]
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
            with self._inflight_guard:
                entry[1] -= 1
                if entry[1] <= 0:
                    self._inflight_locks.pop(lava_id, None)

    def _cache_get(self, lava_id: str) -> Optional[str]:
        with self._cache_lock:
            cached = self._url_cache.get(lava_id)
            if cached is None:
                return None
            url, deadline = cached
            if time.monotonic() < deadline:
                self._url_cache.move_to_end(lava_id)
                return url
            del self._url_cache[lava_id]
            return None

    def _resolve_stream_with_cache_info(self, slug: str) -> Tuple[str, bool]:
        """Resuelve la URL firmada e indica si provino de caché."""
        if not self.enabled:
            raise RuntimeError("Magma deshabilitado")
        meta = self.get_channels().get(slug)
        if meta is None:
            raise ValueError(f"Canal Magma no encontrado: {slug}")
        lava_id = str(meta.get("lava_id") or "").strip()

        hit = self._cache_get(lava_id)
        if hit is not None:
            return hit, True

        with self._lava_lock(lava_id):
            hit = self._cache_get(lava_id)
            if hit is not None:
                return hit, True

            resp = self._http_pool.request(
                "POST",
                MAGMA_GEN_URL_TEMPLATE.format(lava_id=lava_id),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": MAGMA_GEN_USER_AGENT,
                },
                body=f"id={lava_id}&cast=false&device={MAGMA_DEFAULT_DEVICE_ID}&code=".encode("utf-8"),
                timeout=self.request_timeout,
                max_bytes=MAGMA_MAX_RESPONSE_BYTES,
                follow_redirects=False,
            )
            if resp.status in (301, 302, 303, 307, 308):
                signed_url = str(resp.headers.get("Location") or "").strip()
            elif resp.status == 200:
                signed_url = (resp.body or b"").decode("utf-8", errors="replace").strip()
            else:
                raise RuntimeError(f"Magma gen HTTP {resp.status} para {slug}")
            if not signed_url or "\r" in signed_url or "\n" in signed_url:
                raise RuntimeError(f"Respuesta Magma inválida para {slug}")
            parts = urllib.parse.urlsplit(signed_url)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise RuntimeError(f"URL firmada Magma inválida para {slug}")

            with self._cache_lock:
                self._url_cache[lava_id] = (signed_url, time.monotonic() + self.cache_ttl)
                self._url_cache.move_to_end(lava_id)
                while len(self._url_cache) > MAGMA_CACHE_MAX_ENTRIES:
                    self._url_cache.popitem(last=False)
            return signed_url, False

    def resolve_stream(self, slug: str) -> str:
        """Obtiene la URL HLS firmada (caché 45 s) para un slug Magma."""
        signed_url, _ = self._resolve_stream_with_cache_info(slug)
        return signed_url

    def fetch_playlist(self, slug: str, segment_proxy_prefix: str = "") -> str:
        """Descarga, valida y reescribe el M3U8 de un canal Magma."""
        req_headers = get_request_headers_dict()
        slug_suffix = f"&s={urllib.parse.quote(slug, safe='')}"

        for attempt in range(2):
            if getattr(self.resolve_stream, "__func__", None) is MagmaResolver.resolve_stream:
                current_url, was_cached = self._resolve_stream_with_cache_info(slug)
            else:
                meta = self.get_channels().get(slug)
                lava_id = str((meta or {}).get("lava_id") or "").strip()
                was_cached = bool(lava_id and self._cache_get(lava_id) is not None)
                current_url = self.resolve_stream(slug)

            can_retry = attempt == 0 and was_cached
            retry_needed = False
            resp = None

            for hop in range(3):
                if _has_blocked_marker(current_url):
                    self.evict_cache(slug)
                    if can_retry:
                        retry_needed = True
                        break
                    log_warn(f"URL Magma bloqueada para {slug}")
                    raise MagmaUnavailableError(f"Stream Magma no disponible para {slug}")
                if not is_allowed_magma_segment_url(current_url):
                    self.evict_cache(slug)
                    log_warn(f"URL Magma fuera de allowlist para {slug}")
                    raise MagmaUnavailableError(f"Stream Magma no disponible para {slug}")
                try:
                    resp = self._http_pool.request(
                        "GET",
                        current_url,
                        headers=req_headers,
                        timeout=self.request_timeout,
                        max_bytes=MAGMA_MAX_PLAYLIST_BYTES,
                        follow_redirects=False,
                    )
                except Exception as exc:
                    self.evict_cache(slug)
                    log_warn(f"Error descargando playlist Magma para {slug}: {type(exc).__name__}")
                    raise MagmaUnavailableError(f"Error descargando playlist Magma para {slug}") from exc

                if resp.status in (301, 302, 303, 307, 308):
                    loc = str((resp.headers or {}).get("Location") or "").strip()
                    if not loc or hop >= 2:
                        self.evict_cache(slug)
                        log_warn(f"Redirect Magma inválido para {slug} (HTTP {resp.status})")
                        raise MagmaUnavailableError(f"Redirect Magma inválido para {slug}")
                    current_url = urllib.parse.urljoin(current_url, loc)
                    continue
                break

            if retry_needed:
                continue

            status = resp.status if resp is not None else 0
            if status in (401, 403, 404, 410):
                self.evict_cache(slug)
                if can_retry:
                    continue
                log_warn(f"Playlist Magma HTTP {status} para {slug}")
                raise MagmaUnavailableError(f"Playlist Magma HTTP {status} para {slug}", status_code=status)
            if resp is None or status != 200:
                self.evict_cache(slug)
                log_warn(f"Playlist Magma HTTP {status} para {slug}")
                raise MagmaUnavailableError(f"Playlist Magma HTTP {status} para {slug}", status_code=status)

            body_text = (resp.body or b"").decode("utf-8", errors="replace")
            if not body_text.strip() or "#EXTM3U" not in body_text:
                self.evict_cache(slug)
                if can_retry:
                    continue
                log_warn(f"Playlist Magma vacía o sin #EXTM3U para {slug}")
                raise MagmaUnavailableError(f"Playlist Magma inválida para {slug}")

            if _has_blocked_marker(body_text):
                self.evict_cache(slug)
                if can_retry:
                    continue
                log_warn(f"Playlist Magma bloqueada/expirada en origen para {slug}")
                raise MagmaUnavailableError(f"Canal Magma no disponible en origen para {slug}")

            out_lines = []
            media_count = 0
            for raw_line in body_text.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    out_lines.append(raw_line)
                    continue
                if stripped.startswith("#"):
                    if segment_proxy_prefix and (
                        stripped.startswith("#EXT-X-KEY:") or stripped.startswith("#EXT-X-MAP:")
                    ):
                        def _rewrite_uri(match: re.Match) -> str:
                            abs_uri = urllib.parse.urljoin(current_url, match.group(1))
                            if _has_blocked_marker(abs_uri):
                                raise MagmaUnavailableError(f"Recurso Magma bloqueado para {slug}")
                            if is_allowed_magma_segment_url(abs_uri):
                                proxied = (
                                    f"{segment_proxy_prefix}"
                                    f"{urllib.parse.quote(abs_uri, safe='')}{slug_suffix}"
                                )
                                return f'URI="{proxied}"'
                            return match.group(0)

                        try:
                            raw_line = _URI_ATTR_RE.sub(_rewrite_uri, raw_line)
                        except MagmaUnavailableError:
                            self.evict_cache(slug)
                            if can_retry:
                                retry_needed = True
                                break
                            log_warn(f"Recurso Magma bloqueado en tag HLS para {slug}")
                            raise
                    out_lines.append(raw_line)
                    continue

                media_count += 1
                abs_url = urllib.parse.urljoin(current_url, stripped)
                if _has_blocked_marker(abs_url):
                    self.evict_cache(slug)
                    if can_retry:
                        retry_needed = True
                        break
                    log_warn(f"Segmento Magma bloqueado para {slug}")
                    raise MagmaUnavailableError(f"Canal Magma no disponible en origen para {slug}")
                if not is_allowed_magma_segment_url(abs_url):
                    self.evict_cache(slug)
                    log_warn(f"Segmento Magma fuera de allowlist para {slug}")
                    raise MagmaUnavailableError(f"Segmento Magma no permitido para {slug}")
                if segment_proxy_prefix:
                    out_lines.append(
                        f"{segment_proxy_prefix}{urllib.parse.quote(abs_url, safe='')}{slug_suffix}"
                    )
                else:
                    out_lines.append(raw_line)

            if retry_needed:
                continue

            if media_count == 0:
                self.evict_cache(slug)
                if can_retry:
                    continue
                log_warn(f"Playlist Magma sin segmentos para {slug}")
                raise MagmaUnavailableError(f"Playlist Magma sin segmentos para {slug}")

            return "\n".join(out_lines) + ("\n" if body_text.endswith("\n") else "")

        raise MagmaUnavailableError(f"Canal Magma no disponible en origen para {slug}")

    def open_segment_stream(
        self,
        target_url: str,
        timeout: float = 4.5,
        range_header: Optional[str] = None,
        method: str = "GET",
        on_socket: Optional[Callable[[Any], None]] = None,
    ):
        """Abre stream HTTP de segmento/playlist Magma validando allowlist y redirects."""
        if _has_blocked_marker(target_url):
            raise MagmaUnavailableError("Segmento Magma bloqueado en origen")
        if not is_allowed_magma_segment_url(target_url):
            raise ValueError("URL de segmento Magma no permitida")

        method_upper = "HEAD" if str(method or "GET").upper() == "HEAD" else "GET"
        headers = get_request_headers_dict()
        if range_header is not None:
            candidate_range = str(range_header).strip()
            if _RANGE_HEADER_RE.match(candidate_range) and candidate_range != "bytes=-":
                headers["Range"] = candidate_range

        pool = self._segment_pool if self._segment_pool is not None else self._http_pool
        if not hasattr(pool, "open_stream"):
            self._segment_pool = HttpKeepAlivePool(
                ssl_context=create_verified_ssl_context(),
                max_hosts=4,
                max_per_host=4,
                idle_ttl=25.0,
                default_max_redirects=0,
            )
            self._owns_segment_pool = True
            pool = self._segment_pool

        current_url = target_url
        for hop in range(3):
            if _has_blocked_marker(current_url):
                raise MagmaUnavailableError("Segmento Magma bloqueado en origen")
            if not is_allowed_magma_segment_url(current_url):
                raise ValueError("URL de segmento Magma no permitida")

            resp = pool.open_stream(
                method_upper,
                current_url,
                headers=headers,
                timeout=timeout,
                on_socket=on_socket,
            )
            status = int(getattr(resp, "status", None) or getattr(resp, "code", 200) or 200)
            if status in (301, 302, 303, 307, 308):
                hdrs = getattr(resp, "headers", None)
                loc = str((hdrs.get("Location") if hdrs is not None else "") or "").strip()
                try:
                    resp.close()
                except Exception:
                    pass
                if loc and hop < 2:
                    next_url = urllib.parse.urljoin(current_url, loc)
                    if _has_blocked_marker(next_url):
                        raise MagmaUnavailableError("Redirect Magma a contenido bloqueado")
                    if not is_allowed_magma_segment_url(next_url):
                        raise ValueError("Redirect Magma fuera de allowlist")
                    current_url = next_url
                    continue
                raise MagmaUnavailableError(
                    f"Demasiados redirects en segmento Magma (HTTP {status})",
                    status_code=status,
                )
            if status not in (200, 206):
                try:
                    resp.close()
                except Exception:
                    pass
                raise MagmaUnavailableError(
                    f"Segmento Magma HTTP {status}",
                    status_code=status,
                )
            return resp

        raise MagmaUnavailableError("Demasiados redirects en segmento Magma")

    def close(self) -> None:
        if self._owns_pool:
            self._http_pool.close()
        if self._owns_segment_pool and self._segment_pool is not None and self._segment_pool is not self._http_pool:
            self._segment_pool.close()
