"""
Resolver on-demand de canales [17] MAGMA (HLS sin DRM) para IPTV Flow Proxy.
Una sola responsabilidad: mapear slug `magma-*` -> URL HLS firmada efímera.
"""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import json
from pathlib import Path
import threading
import time
from typing import Any, Dict, Optional, Tuple
import urllib.parse

from .utils import HttpKeepAlivePool, get_addon_setting, log_warn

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

_DEFAULT_CHANNELS_PATH = Path(__file__).resolve().parent / "magma_channels.json"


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
        self._channels_version = 1
        self._url_cache: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._inflight_locks: Dict[str, list] = {}
        self._inflight_guard = threading.Lock()
        if http_pool is None:
            self._http_pool = HttpKeepAlivePool(
                max_hosts=4, max_per_host=2, idle_ttl=25.0, default_max_redirects=0
            )
            self._owns_pool = True
        else:
            self._http_pool = http_pool
            self._owns_pool = False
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
        self._channels_version += 1
        return len(data)

    def reload(self) -> int:
        """Limpia la caché de URLs y recarga el catálogo."""
        self.clear_cache()
        return self.load_channels()

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._url_cache.clear()

    def get_channels(self) -> Dict[str, Dict[str, Any]]:
        """Devuelve los canales habilitados con lava_id válido."""
        return {
            slug: meta
            for slug, meta in self._channels.items()
            if bool(meta.get("enabled", True)) and str(meta.get("lava_id") or "").strip()
        }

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

    def resolve_stream(self, slug: str) -> str:
        """Obtiene la URL HLS firmada (caché 45 s) para un slug Magma."""
        if not self.enabled:
            raise RuntimeError("Magma deshabilitado")
        meta = self.get_channels().get(slug)
        if meta is None:
            raise ValueError(f"Canal Magma no encontrado: {slug}")
        lava_id = str(meta.get("lava_id") or "").strip()

        hit = self._cache_get(lava_id)
        if hit is not None:
            return hit

        with self._lava_lock(lava_id):
            hit = self._cache_get(lava_id)
            if hit is not None:
                return hit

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
            return signed_url

    def close(self) -> None:
        if self._owns_pool:
            self._http_pool.close()
