"""
Servidor HTTP multi-hilo local para IPTV Flow Proxy (127.0.0.1:18080).
Exclusivo Telecom Flow Telecom Argentina.
"""

from __future__ import annotations

from collections import OrderedDict
import concurrent.futures
from contextlib import contextmanager
import datetime
import email.utils
import gzip
import hashlib
import http.server
import json
import logging
import os
from pathlib import Path
import re
import socket
import socketserver
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
import urllib.parse
import zlib

from .flow_epg import get_epg_provider
from .flow_keys import extract_cdn_channel_id, get_default_vault
from .flow_proxy import (
    USER_AGENT,
    FlowProxyResolver,
    rewrite_live_manifest_baseurl,
    safe_host,
)
from .magma_resolver import (
    MagmaResolver,
    MagmaUnavailableError,
    is_allowed_magma_segment_url,
)
from .prewarm_store import (
    invalidate_playlist_snapshot,
    load_epg_snapshot,
    load_playlist_snapshot,
    save_playlist_snapshot,
)
from .utils import (
    HttpKeepAlivePool,
    create_insecure_ssl_context,
    get_addon_profile_dir,
    log_warn,
)

logger = logging.getLogger("flowproxy_http")

VALID_SLUG_RE = re.compile(r"^[a-z0-9_\-]+$")

_LOGO_MAX_BYTES = 512 * 1024  # 512 KB protect CMA/Mali-450 on 1 GB RAM stick
_LOGO_NEGATIVE_TTL_SECONDS = 3600.0
_logo_negative_cache: OrderedDict = OrderedDict()
_logo_negative_lock = threading.Lock()
# LRU cap for negative logo cache
_LOGO_NEGATIVE_MAX_ENTRIES = 1024
_LOGO_REMOTE_TIMEOUT_SECONDS = 2.5
_LOGO_REMOTE_MAX_CONCURRENT = 2
_LOGO_REMOTE_ACQUIRE_TIMEOUT = 0.25
_logo_remote_semaphore = threading.BoundedSemaphore(_LOGO_REMOTE_MAX_CONCURRENT)
_LOGO_META_MAX_ENTRIES = 512
_logo_meta_cache: OrderedDict[str, Tuple[int, int, str, str]] = OrderedDict()
_logo_meta_lock = threading.Lock()
_M3U_CACHE_MAX_ENTRIES = 8
_M3U_CACHE_LIGHT_MAX_ENTRIES = 2
EPG_STREAM_CHUNK_SIZE = 65536
FORBIDDEN_PORTS = frozenset({80, 443, 8080, 9090, 9777, 18081, 18082, *range(18083, 18103)})

_cached_profile_fn: Optional[Callable[[], Path]] = None
_cached_profile_dir: Optional[Path] = None
_profile_dir_lock = threading.Lock()

_logo_http_pool: Optional[HttpKeepAlivePool] = None
_logo_pool_lock = threading.Lock()
_logo_inflight_locks: Dict[str, list] = {}
_logo_inflight_guard = threading.Lock()

_m3u_cache: OrderedDict[str, Tuple[bytes, str, Any, Any, int, Any, Any, Any]] = OrderedDict()
_m3u_cache_lock = threading.Lock()
_epg_gzip_cache: Optional[Tuple[str, int, bytes]] = None
_epg_gzip_cache_lock = threading.Lock()
_playlist_repair_lock = threading.Lock()
_playlist_repair_inflight = False

_custom_m3u_manager: Optional[Any] = None
_custom_m3u_manager_lock = threading.Lock()


def get_custom_m3u_manager(*, trigger_refresh: bool = False) -> Any:
    """Gestor singleton de listas M3U externas opt-in (sin red en /status ni bajo lock)."""
    global _custom_m3u_manager
    mgr = _custom_m3u_manager
    if mgr is None:
        with _custom_m3u_manager_lock:
            if _custom_m3u_manager is None:
                from .custom_m3u import CustomM3uManager

                _custom_m3u_manager = CustomM3uManager()
            mgr = _custom_m3u_manager
    if trigger_refresh:
        try:
            mgr.refresh_async()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"custom_m3u no pudo iniciar descarga: {type(exc).__name__}")
    return mgr


def reset_custom_m3u_manager() -> None:
    """Limpia el singleton (tests/reconfiguración en caliente)."""
    global _custom_m3u_manager
    with _custom_m3u_manager_lock:
        _custom_m3u_manager = None


def _m3u_cache_max_entries() -> int:
    """Tope de entradas de caché M3U según perfil (2 light, 8 balanced/high)."""
    try:
        from .device_profile import get_device_profile

        prof = get_device_profile()
        tier = str(getattr(prof, "tier", "") or "").strip().lower()
    except Exception:  # noqa: BLE001
        return _M3U_CACHE_MAX_ENTRIES
    if tier == "light":
        return _M3U_CACHE_LIGHT_MAX_ENTRIES
    return _M3U_CACHE_MAX_ENTRIES

# R7: DRM capabilities se calculan UNA vez en el hilo del servicio. Los hilos
# HTTP de /status y /health leen únicamente este snapshot y jamás invocan
# xbmc.executeJSONRPC() (evita bloqueos durante el apagado).
_drm_caps_lock = threading.Lock()
_cached_drm_caps: Optional[Dict[str, Any]] = None


def set_cached_drm_capabilities(caps: Any) -> None:
    """Publica el snapshot DRM calculado por el hilo de service.py."""
    global _cached_drm_caps
    if caps is None:
        return
    if isinstance(caps, dict):
        snapshot = {
            "widevine_level": str(caps.get("widevine_level") or "unknown"),
            "clearkey_available": bool(caps.get("clearkey_available", False)),
            "inputstream_adaptive": bool(caps.get("inputstream_adaptive", False)),
        }
    else:
        snapshot = {
            "widevine_level": str(getattr(caps, "widevine_level", "unknown") or "unknown"),
            "clearkey_available": bool(getattr(caps, "clearkey_available", False)),
            "inputstream_adaptive": bool(getattr(caps, "inputstream_adaptive", False)),
        }
    with _drm_caps_lock:
        _cached_drm_caps = snapshot


def get_cached_drm_capabilities(vault_keys: int = 0) -> Dict[str, Any]:
    """Devuelve el snapshot DRM cacheado sin tocar JSON-RPC ni hardware."""
    with _drm_caps_lock:
        snapshot = dict(_cached_drm_caps) if _cached_drm_caps is not None else None
    keys = max(0, int(vault_keys or 0))
    if snapshot is None:
        return {
            "widevine_level": "unknown",
            "clearkey_available": keys > 0,
            "inputstream_adaptive": False,
        }
    snapshot["clearkey_available"] = bool(snapshot.get("clearkey_available") or keys > 0)
    return snapshot



def _load_epg_ids() -> dict[str, str]:
    mapping_file = Path(__file__).resolve().parent / "epg_ids.json"
    try:
        with mapping_file.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError) as exc:
        logger.warning("No se pudo cargar epg_ids.json: %s", exc)
        return {}


EPG_IDS = None
_epg_ids_lock = threading.Lock()


def _get_epg_ids() -> dict[str, str]:
    """Carga el mapa EPG sólo cuando se construye una playlist."""
    global EPG_IDS
    if EPG_IDS is None:
        with _epg_ids_lock:
            if EPG_IDS is None:
                EPG_IDS = _load_epg_ids()
    return EPG_IDS

CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    socket.timeout,
)


def _detect_image_content_type(data: bytes) -> Optional[str]:
    """Detecta el tipo real de una imagen por sus bytes mágicos."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    return None


def _escape_attr(value: str) -> str:
    """Escapa comillas en valores de atributos de la M3U."""
    return str(value).replace('"', "&quot;").replace("\r", "").replace("\n", "")


def _get_cached_profile_dir() -> Path:
    """Cachea en memoria el directorio de perfil evitando llamadas repetidas a Kodi."""
    global _cached_profile_fn, _cached_profile_dir
    fn = get_addon_profile_dir
    with _profile_dir_lock:
        if _cached_profile_dir is not None and _cached_profile_fn is fn:
            return _cached_profile_dir
    result = fn()
    with _profile_dir_lock:
        _cached_profile_fn = fn
        _cached_profile_dir = result
    return result


def _get_logo_http_pool() -> HttpKeepAlivePool:
    """Devuelve pool keep-alive compartido para descarga de logos."""
    global _logo_http_pool
    if _logo_http_pool is None:
        with _logo_pool_lock:
            if _logo_http_pool is None:
                _logo_http_pool = HttpKeepAlivePool(
                    ssl_context=create_insecure_ssl_context(),
                    max_hosts=8,
                    max_per_host=2,
                    idle_ttl=25.0,
                    default_max_redirects=2,
                )
    return _logo_http_pool


@contextmanager
def _logo_url_lock(url_hash: str):
    """Lock single-flight por URL para deduplicar descargas concurrentes de logos."""
    with _logo_inflight_guard:
        entry = _logo_inflight_locks.get(url_hash)
        if entry is None:
            entry = [threading.Lock(), 0]
            _logo_inflight_locks[url_hash] = entry
        entry[1] += 1
    lock = entry[0]
    lock.acquire()
    try:
        yield
    finally:
        lock.release()
        with _logo_inflight_guard:
            entry[1] -= 1
            if entry[1] <= 0:
                _logo_inflight_locks.pop(url_hash, None)


def _etag_matches(etag: str, header_value: Optional[str]) -> bool:
    """Evalúa coincidencia de ETag contra cabecera If-None-Match."""
    if not etag or not header_value:
        return False
    inm = header_value.strip()
    if inm == "*":
        return True
    norm_etag = etag[2:].strip() if etag.startswith("W/") else etag.strip()
    for token in inm.split(","):
        cand = token.strip()
        if cand.startswith("W/"):
            cand = cand[2:].strip()
        if cand == norm_etag:
            return True
    return False


def _is_not_modified(headers: Any, etag: str, mtime: Optional[float] = None) -> bool:
    """Evalúa If-None-Match (prioritario) y opcionalmente If-Modified-Since."""
    if headers is None:
        return False
    inm = headers.get("If-None-Match")
    if inm is not None and str(inm).strip():
        return _etag_matches(etag, str(inm))
    if mtime is None:
        return False
    ims = headers.get("If-Modified-Since")
    if not ims:
        return False
    try:
        parsed = email.utils.parsedate_to_datetime(str(ims).strip())
        if parsed is None:
            return False
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return int(mtime) <= int(parsed.timestamp())
    except (TypeError, ValueError, OverflowError):
        return False


def _clear_m3u_cache() -> None:
    """Invalida la caché serializada de playlists M3U."""
    with _m3u_cache_lock:
        _m3u_cache.clear()


def _clear_epg_gzip_cache() -> None:
    """Libera el caché gzip de EPG en memoria."""
    global _epg_gzip_cache
    with _epg_gzip_cache_lock:
        _epg_gzip_cache = None


def _repair_playlist_snapshot_async(body: bytes, port: int, channel_count: int) -> None:
    """Repara el archivo ausente sin retrasar la respuesta del cache hit.

    Single-flight: una sola reparación en vuelo aunque lleguen muchas
    peticiones concurrentes de ``/playlist.m3u``.
    """
    global _playlist_repair_inflight
    with _playlist_repair_lock:
        if _playlist_repair_inflight:
            return
        _playlist_repair_inflight = True
    profile_dir = str(_get_cached_profile_dir())

    def _save() -> None:
        global _playlist_repair_inflight
        try:
            if not save_playlist_snapshot(
                profile_dir,
                body,
                port,
                channel_count=channel_count,
                fsync=False,
                app_version=APP_VERSION,
            ):
                logger.warning("No se pudo reparar el snapshot de playlist ausente")
        except (OSError, TypeError, ValueError) as exc:
            logger.warning("Error reparando snapshot de playlist: %s", exc)
        finally:
            with _playlist_repair_lock:
                _playlist_repair_inflight = False

    try:
        threading.Thread(target=_save, name="flowproxy-playlist-repair", daemon=True).start()
    except Exception:
        with _playlist_repair_lock:
            _playlist_repair_inflight = False


# ---------------------------------------------------------------------------
# Disney+ (v1.6.0): compuertas locales, sin red ni imports pesados
# ---------------------------------------------------------------------------
APP_VERSION = "2.1.12"
DISNEY_BINDING_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,159}$")
DISNEY_LICENSE_MAX_BYTES = 1024 * 1024
DGO_LICENSE_MAX_BYTES = 1024 * 1024
_DGO_GROUP_BACKUP = "[20] DGO BACKUP"
_DGO_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36"
)
_DGO_STREAM_HEADERS = (
    f"User-Agent={urllib.parse.quote(_DGO_USER_AGENT, safe='/')}"
    f"&Origin={urllib.parse.quote('https://www.directvgo.com', safe='/')}"
    f"&Referer={urllib.parse.quote('https://www.directvgo.com/', safe='/')}"
)
_DISNEY_GATE_TTL = 5.0
_DISNEY_GROUP_LINEAR = "[18] DISNEY+ / ESPN"
_DISNEY_GROUP_EVENTS = "[19] DISNEY+ EVENTOS"
_ESPN_LOGO_RE = re.compile(r"^\s*espn\s*(\d+)?", re.IGNORECASE)
_disney_gate_lock = threading.Lock()
_disney_gate_state: Tuple[float, bool] = (0.0, False)
_disney_import_warned = False


def _disney_setting_enabled() -> bool:
    """Lee disney_enabled (default true). Sin red."""
    try:
        import xbmcaddon  # type: ignore[import-not-found]
    except ImportError:
        return True
    try:
        raw = xbmcaddon.Addon("service.iptv.flowproxy").getSetting("disney_enabled")
    except Exception:
        return True
    return str(raw or "true").strip().lower() != "false"


def _disney_session_file() -> Path:
    env = os.environ.get("DISNEY_SESSION_PATH")
    if env:
        return Path(env)
    return _get_cached_profile_dir() / "disney_session.json"


def disney_active(force: bool = False) -> bool:
    """True si Disney está habilitado y existe disney_session.json (stat local, cache 5 s)."""
    global _disney_gate_state
    now = time.monotonic()
    with _disney_gate_lock:
        ts, val = _disney_gate_state
        if not force and ts and (now - ts) < _DISNEY_GATE_TTL:
            return val
    try:
        val = _disney_setting_enabled() and _disney_session_file().is_file()
    except Exception:
        val = False
    with _disney_gate_lock:
        _disney_gate_state = (now, val)
    return val


def _disney_logo_slug(meta: Dict[str, Any], bid: str = "") -> Optional[str]:
    """Slug de logo local /logo/espn* para señales ESPN; None en el resto."""
    if bid:
        from .disney.contract import DISNEY_LINEAR_LOGO_SLUGS
        mapped = DISNEY_LINEAR_LOGO_SLUGS.get(bid)
        if mapped:
            return mapped
    title = str(meta.get("title") or "")
    m = _ESPN_LOGO_RE.match(title)
    if not m:
        return None
    n = m.group(1)
    return "espn" if n in (None, "1") else f"espn-{n}"


def _suffix_etag(etag: str, tag: str) -> str:
    if not tag:
        return etag
    if etag.endswith('"'):
        return f'{etag[:-1]}-{tag}"'
    return f"{etag}-{tag}"


def _dgo_setting_enabled() -> bool:
    """Lee enable_dgo_backup (opt-in estricto, default false). Sin red."""
    from .utils import get_addon_setting

    raw = get_addon_setting("enable_dgo_backup", "")
    if not raw:
        try:
            import xbmcaddon  # type: ignore[import-not-found]

            raw = xbmcaddon.Addon("service.iptv.flowproxy").getSetting("enable_dgo_backup")
        except Exception:
            raw = ""
    return str(raw or "false").strip().lower() in ("true", "1", "yes", "on")


def _dgo_widevine_fallback_enabled() -> bool:
    """Lee dgo_widevine_fallback (opt-in estricto, default false). Sin red."""
    from .utils import get_addon_setting

    raw = get_addon_setting("dgo_widevine_fallback", "")
    if not raw:
        try:
            import xbmcaddon  # type: ignore[import-not-found]

            raw = xbmcaddon.Addon("service.iptv.flowproxy").getSetting("dgo_widevine_fallback")
        except Exception:
            raw = ""
    return str(raw or "false").strip().lower() in ("true", "1", "yes", "on")


class FlowProxyHandler(http.server.BaseHTTPRequestHandler):
    """Manejador de peticiones HTTP/1.1 para endpoints de Flow."""

    protocol_version = "HTTP/1.1"
    server_version = f"FlowProxy/{APP_VERSION}"
    timeout = 5.0
    disable_nagle_algorithm = True
    # No se instancia al importar: el resolver se crea de forma perezosa
    # después de aplicar una eventual auto-actualización local.
    resolver: Optional[FlowProxyResolver] = None
    _resolver_lock = threading.Lock()
    _is_playing_fn: Optional[Callable[[], bool]] = None

    @classmethod
    def set_is_playing_fn(cls, fn: Optional[Callable[[], bool]]) -> None:
        """Registra callable atómico de estado de reproducción muestreado en hilo principal."""
        cls._is_playing_fn = fn

    @classmethod
    def get_resolver(cls) -> FlowProxyResolver:
        """Obtiene (o crea, de forma thread-safe) el resolver del add-on."""
        if cls.resolver is None:
            with cls._resolver_lock:
                if cls.resolver is None:
                    cls.resolver = FlowProxyResolver()
        return cls.resolver

    @classmethod
    def reset_resolver(cls) -> None:
        """Resetea la referencia singleton de FlowProxyResolver tras shutdown."""
        with cls._resolver_lock:
            cls.resolver = None

    magma_resolver: Optional[MagmaResolver] = None
    _magma_resolver_lock = threading.Lock()

    @classmethod
    def get_magma_resolver(cls) -> MagmaResolver:
        """Obtiene (o crea, de forma thread-safe y perezosa) el resolver Magma."""
        if cls.magma_resolver is None:
            with cls._magma_resolver_lock:
                if cls.magma_resolver is None:
                    cls.magma_resolver = MagmaResolver()
        return cls.magma_resolver

    @classmethod
    def close_magma_resolver(cls) -> None:
        """Cierra el resolver Magma sólo si fue instanciado."""
        with cls._magma_resolver_lock:
            inst, cls.magma_resolver = cls.magma_resolver, None
        if inst is not None:
            close_fn = getattr(inst, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Error cerrando resolver Magma: {type(exc).__name__}")

    disney_resolver: Optional[Any] = None
    _disney_resolver_lock = threading.Lock()

    @classmethod
    def get_disney_resolver(cls) -> Any:
        """Obtiene (o crea, perezosamente y thread-safe) el resolver Disney+.

        No realiza red. Lanza ImportError si el módulo no está disponible.
        """
        if cls.disney_resolver is None:
            with cls._disney_resolver_lock:
                if cls.disney_resolver is None:
                    from .disney.resolver import DisneyResolver

                    inst = DisneyResolver(is_playing_fn=cls._is_playing_fn)
                    hook = getattr(inst, "set_on_refreshed", None)
                    if callable(hook):
                        hook(_clear_m3u_cache)
                    cls.disney_resolver = inst
        return cls.disney_resolver

    @classmethod
    def close_disney_resolver(cls) -> None:
        """Cierra el resolver Disney sólo si fue instanciado."""
        with cls._disney_resolver_lock:
            inst, cls.disney_resolver = cls.disney_resolver, None
        if inst is not None:
            close_fn = getattr(inst, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Error cerrando resolver Disney: {type(exc).__name__}")

    @classmethod
    def maybe_refresh_disney_catalog(cls) -> bool:
        """Dispara chequeo no bloqueante del catálogo Disney+ si corresponde."""
        if not disney_active():
            return False
        disney = cls._disney_or_none()
        if disney is None:
            return False
        prev_ver = str(getattr(disney, "bindings_version", "") or "")
        catalog = getattr(disney, "catalog_client", None)
        poll_fn = getattr(catalog, "maybe_refresh_for_poll", None) if catalog is not None else None
        if callable(poll_fn):
            poll_fn()
        else:
            disney.get_bindings(allow_stale=True)
        new_ver = str(getattr(disney, "bindings_version", "") or "")
        if new_ver != prev_ver:
            try:
                invalidate_playlist_snapshot(str(_get_cached_profile_dir()))
            except OSError:
                pass
            _clear_m3u_cache()
        return True

    @classmethod
    def _disney_or_none(cls) -> Optional[Any]:
        """Resolver Disney si está habilitado y configurado; si no, None (silencioso)."""
        global _disney_import_warned
        if not disney_active():
            return None
        try:
            return cls.get_disney_resolver()
        except Exception as exc:  # noqa: BLE001
            if not _disney_import_warned:
                _disney_import_warned = True
                log_warn(f"Disney+ no disponible: {type(exc).__name__}")
            return None

    dgo_resolver: Optional[Any] = None
    _dgo_resolver_lock = threading.Lock()

    @classmethod
    def get_dgo_resolver(cls) -> Optional[Any]:
        """Obtiene (o crea, lazy y thread-safe) el resolver DGO sólo si está habilitado."""
        if not _dgo_setting_enabled():
            return None
        if cls.dgo_resolver is None:
            with cls._dgo_resolver_lock:
                if cls.dgo_resolver is None:
                    from .dgo_resolver import DgoResolver

                    cls.dgo_resolver = DgoResolver(profile_dir=_get_cached_profile_dir())
        return cls.dgo_resolver

    @classmethod
    def close_dgo_resolver(cls) -> None:
        """Cierra el resolver DGO sólo si fue instanciado."""
        with cls._dgo_resolver_lock:
            inst, cls.dgo_resolver = cls.dgo_resolver, None
        if inst is not None:
            close_fn = getattr(inst, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Error cerrando resolver DGO: {type(exc).__name__}")

    def log_message(self, format: str, *args) -> None:
        # Evitar inundación de stdout/kodi.log con cada fragmento
        pass

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Envía errores HTTP con Content-Length para conservar persistencia HTTP/1.1."""
        try:
            shortmsg, longmsg = self.responses[code]
        except KeyError:
            shortmsg, longmsg = "Error", "Error"
        msg = shortmsg if message is None else str(message)
        body_text = f"{code} {msg}\n" if explain is None else f"{code} {msg}: {explain}\n"
        body = body_text.encode("utf-8", errors="replace")
        self.send_response(code, msg)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if getattr(self, "close_connection", False):
            self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if getattr(self, "command", "GET") != "HEAD" and body:
            self._write_body(body)

    def _write_body(self, data: bytes) -> bool:
        if getattr(self.server, "stop_event", threading.Event()).is_set():
            return False
        try:
            self.wfile.write(data)
            return True
        except CLIENT_DISCONNECT_ERRORS:
            return False

    def _note_playlist_request(self) -> None:
        """Cuenta pedidos reales de la playlist propia (Kodi/PVR IPTV Simple)."""
        try:
            path = urllib.parse.urlsplit(getattr(self, "path", "") or "").path
            if path not in ("/playlist.m3u", "/playlist.m3u8"):
                return
            server = getattr(self, "server", None)
            if server is None:
                return
            server.playlist_request_count = int(
                getattr(server, "playlist_request_count", 0)
            ) + 1
        except Exception:
            pass

    @staticmethod
    def _mapping_host(resolver, slug: str) -> str:
        """Devuelve sólo el host de la URL conocida del canal, para logs."""
        mappings = getattr(resolver, "_slug_mappings", {}) or {}
        meta = mappings.get(slug) or {}
        url = meta.get("clear_url") or meta.get("direct_url")
        return safe_host(url) if url else "<host-desconocido>"

    @staticmethod
    def _logo_cache_is_negative(slug: str) -> bool:
        """LRU: devuelve True si el slug está en la caché negativa (y aún vigente)."""
        with _logo_negative_lock:
            if slug in _logo_negative_cache:
                deadline = _logo_negative_cache[slug]
                if time.monotonic() < deadline:
                    if isinstance(_logo_negative_cache, OrderedDict):
                        _logo_negative_cache.move_to_end(slug)
                    return True
                del _logo_negative_cache[slug]
            return False

    @staticmethod
    def _mark_logo_negative(slug: str) -> None:
        with _logo_negative_lock:
            _logo_negative_cache[slug] = time.monotonic() + _LOGO_NEGATIVE_TTL_SECONDS
            if isinstance(_logo_negative_cache, OrderedDict):
                _logo_negative_cache.move_to_end(slug)
                while len(_logo_negative_cache) > _LOGO_NEGATIVE_MAX_ENTRIES:
                    _logo_negative_cache.popitem(last=False)
            else:
                while len(_logo_negative_cache) > _LOGO_NEGATIVE_MAX_ENTRIES:
                    _logo_negative_cache.pop(next(iter(_logo_negative_cache)))

    def _send_logo_not_found(self) -> None:
        self.close_connection = True
        self.send_response(404)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def _send_logo_busy(self) -> None:
        self.close_connection = True
        self.send_response(503)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Retry-After", "15")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    @staticmethod
    def _store_logo_meta(path: Path, mtime_ns: int, size: int, etag: str, content_type: str) -> None:
        key = str(path)
        with _logo_meta_lock:
            _logo_meta_cache[key] = (mtime_ns, size, etag, content_type)
            _logo_meta_cache.move_to_end(key)
            while len(_logo_meta_cache) > _LOGO_META_MAX_ENTRIES:
                _logo_meta_cache.popitem(last=False)

    @staticmethod
    def _read_cached_logo(path: Path) -> Optional[Tuple[bytes, str]]:
        if not path.is_file():
            return None
        try:
            data = path.read_bytes()
        except OSError:
            return None
        content_type = _detect_image_content_type(data)
        if content_type and data and len(data) <= _LOGO_MAX_BYTES:
            return data, content_type
        return None

    def _try_serve_cached_logo(self, path: Path, is_head: bool) -> bool:
        try:
            st = path.stat()
        except OSError:
            return False
        if st.st_size <= 0 or st.st_size > _LOGO_MAX_BYTES:
            return False

        key = str(path)
        meta: Optional[Tuple[int, int, str, str]] = None
        with _logo_meta_lock:
            cand = _logo_meta_cache.get(key)
            if cand is not None and cand[0] == st.st_mtime_ns and cand[1] == st.st_size:
                _logo_meta_cache.move_to_end(key)
                meta = cand

        if meta is not None:
            _, c_size, c_etag, c_ct = meta
            if _is_not_modified(getattr(self, "headers", None), c_etag):
                self.close_connection = True
                self.send_response(304)
                self.send_header("ETag", c_etag)
                self.send_header("Cache-Control", "public, max-age=604800")
                self.send_header("Connection", "close")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True
            if is_head:
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", c_ct)
                self.send_header("Content-Length", str(c_size))
                self.send_header("ETag", c_etag)
                self.send_header("Cache-Control", "public, max-age=604800")
                self.send_header("Connection", "close")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                return True
            try:
                data = path.read_bytes()
            except OSError:
                return False
            if len(data) == c_size:
                self._send_logo_ok(data, c_ct, is_head=False, etag=c_etag)
                return True

        cached = self._read_cached_logo(path)
        if cached is None:
            return False
        data, content_type = cached
        etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
        self._store_logo_meta(path, st.st_mtime_ns, len(data), etag, content_type)
        self._serve_logo_hit(data, content_type, is_head, etag=etag)
        return True

    def _serve_logo_hit(
        self,
        data: bytes,
        content_type: str,
        is_head: bool,
        etag: Optional[str] = None,
    ) -> None:
        if not etag:
            etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
        if _is_not_modified(getattr(self, "headers", None), etag):
            self.close_connection = True
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=604800")
            self.send_header("Connection", "close")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send_logo_ok(data, content_type, is_head, etag=etag)

    def _serve_logo(self, slug: str, resolver, is_head: bool = False) -> None:
        """Sirve el logo deduplicado por sha256(logo_url) con compatibilidad {slug}.img."""
        if self._logo_cache_is_negative(slug):
            self._send_logo_not_found()
            return

        mappings = getattr(resolver, "_slug_mappings", {}) or {}
        meta = mappings.get(slug) or {}
        logo_url = meta.get("tvg_logo")
        # Algunos resolvers conservan la entrada de canal pero pierden el
        # metadato de logo; reutilizar sólo aliases presentes en el mapa local.
        if not logo_url and slug == "tv-publica":
            logo_url = (mappings.get("tv-publica") or {}).get("tvg_logo")
        if not logo_url and slug not in mappings:
            magma = self.magma_resolver or self.get_magma_resolver()
            logo_url = magma.get_logo_url(slug)
        has_valid_url = isinstance(logo_url, str) and logo_url.startswith("https://")

        cache_dir = _get_cached_profile_dir() / "logos"
        url_hash = hashlib.sha256(logo_url.encode("utf-8")).hexdigest() if has_valid_url else ""
        hash_cache_path = (cache_dir / f"{url_hash}.img") if url_hash else None
        legacy_cache_path = cache_dir / f"{slug}.img"

        for candidate in (hash_cache_path, legacy_cache_path):
            if candidate is None:
                continue
            if self._try_serve_cached_logo(candidate, is_head):
                return

        if bool(getattr(resolver, "local_logos_only", False)):
            self._mark_logo_negative(slug)
            self._send_logo_not_found()
            return

        if not has_valid_url or hash_cache_path is None:
            log_warn(f"Logo no disponible para {slug}")
            self._mark_logo_negative(slug)
            self._send_logo_not_found()
            return

        if not _logo_remote_semaphore.acquire(timeout=_LOGO_REMOTE_ACQUIRE_TIMEOUT):
            self._send_logo_busy()
            return

        temp_path = None
        try:
            with _logo_url_lock(url_hash):
                if self._try_serve_cached_logo(hash_cache_path, is_head):
                    return

                cache_dir.mkdir(parents=True, exist_ok=True)
                resp = _get_logo_http_pool().request(
                    "GET",
                    logo_url,
                    headers={"User-Agent": USER_AGENT},
                    timeout=_LOGO_REMOTE_TIMEOUT_SECONDS,
                    max_bytes=_LOGO_MAX_BYTES + 1,
                    follow_redirects=True,
                )
                if resp.status < 200 or resp.status >= 300:
                    raise ValueError(f"HTTP {resp.status}")
                data = resp.body

                content_type = _detect_image_content_type(data)
                if len(data) > _LOGO_MAX_BYTES or content_type is None:
                    raise ValueError("Respuesta de logo inválida")

                temp_path = cache_dir / f".{url_hash}.img.tmp-{os.getpid()}-{threading.get_ident()}"
                temp_path.write_bytes(data)
                os.replace(temp_path, hash_cache_path)
                temp_path = None
                etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
                try:
                    st = hash_cache_path.stat()
                    self._store_logo_meta(hash_cache_path, st.st_mtime_ns, len(data), etag, content_type)
                except OSError:
                    pass

            self._serve_logo_hit(data, content_type, is_head, etag=etag)
            return
        except Exception as exc:
            log_warn(f"Fallo descargando logo de {slug} ({safe_host(logo_url)}): {exc}")
            self._mark_logo_negative(slug)
            self._send_logo_not_found()
        finally:
            _logo_remote_semaphore.release()
            if temp_path is not None and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

    def _send_logo_ok(
        self,
        data: bytes,
        content_type: str,
        is_head: bool,
        etag: Optional[str] = None,
    ) -> None:
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Cache-Control", "public, max-age=604800")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if not is_head:
            self._write_body(data)

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Range, Authorization, Content-Type")
        self.end_headers()

    def do_HEAD(self) -> None:
        self._handle_request(is_head=True)

    def do_GET(self) -> None:
        self._handle_request(is_head=False)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        origin = str(self.headers.get("Origin") or "").strip()
        if origin:
            origin_host = (urllib.parse.urlsplit(origin).hostname or "").lower()
            if origin_host not in ("127.0.0.1", "localhost", "::1"):
                self.send_error(403, "Origin no permitido")
                return
        if path == "/sync":
            try:
                content_len = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
                self.send_error(400, "Content-Length inválido")
                return
            if content_len < 0:
                self.close_connection = True
                self.send_error(400, "Content-Length inválido")
                return
            if content_len > 65536:
                self.close_connection = True
            elif content_len > 0:
                try:
                    self.rfile.read(content_len)
                except Exception:
                    self.close_connection = True
            resolver = self.resolver or self.get_resolver()
            self._handle_sync(resolver, is_head=False)
            return
        if path.startswith("/disney/license/"):
            self._handle_disney_license(path[len("/disney/license/"):])
            return
        if path.startswith("/dgo/license/"):
            self._handle_dgo_license(path[len("/dgo/license/"):])
            return
        if path == "/api/cache/clear":
            try:
                content_len = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
                self.send_error(400, "Content-Length inválido")
                return
            if content_len < 0:
                self.close_connection = True
                self.send_error(400, "Content-Length inválido")
                return
            if content_len > 65536:
                self.close_connection = True
            elif content_len > 0:
                try:
                    self.rfile.read(content_len)
                except Exception:
                    self.close_connection = True
            resolver = self.resolver or self.get_resolver()
            cache_lock = getattr(resolver, "_cache_lock", None)
            ch_cache = getattr(resolver, "_channel_cache", None)
            slug_backoff = getattr(resolver, "_slug_backoff_until", None)
            if cache_lock is not None:
                with cache_lock:
                    if isinstance(ch_cache, dict):
                        ch_cache.clear()
                    if isinstance(slug_backoff, dict):
                        slug_backoff.clear()
            else:
                if isinstance(ch_cache, dict):
                    ch_cache.clear()
                if isinstance(slug_backoff, dict):
                    slug_backoff.clear()
            if hasattr(resolver, "_seed_backoff_until"):
                resolver._seed_backoff_until = 0.0
            dgo_inst = getattr(type(self), "dgo_resolver", None)
            if dgo_inst is not None and callable(getattr(dgo_inst, "clear_caches", None)):
                dgo_inst.clear_caches()
            _clear_m3u_cache()
            _clear_epg_gzip_cache()
            try:
                invalidate_playlist_snapshot(str(_get_cached_profile_dir()))
            except OSError:
                pass
            self._send_simple(200, b'{"status":"ok","cleared":true}', "application/json")
            return
        self.send_error(405, "Método no permitido")

    def _handle_sync(self, resolver, is_head: bool = False) -> None:
        """Recarga settings, mappings, bóveda ClearKey, invalida M3U y programa refresco EPG."""
        refresh_settings_fn = getattr(resolver, "refresh_settings", None)
        if callable(refresh_settings_fn):
            refresh_settings_fn()
        load_mappings_fn = getattr(resolver, "load_mappings", None)
        if callable(load_mappings_fn):
            load_mappings_fn()
        reload_credentials_fn = getattr(resolver, "reload_credentials", None)
        if callable(reload_credentials_fn):
            try:
                reload_credentials_fn()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Sync credenciales Flow falló: {type(exc).__name__}")
        ch_cache = getattr(resolver, "_channel_cache", None)
        if isinstance(ch_cache, dict):
            ch_cache.clear()

        vault = get_default_vault()
        flow_vault_synced = False
        sync_remote_fn = getattr(vault, "sync_remote", None)
        if callable(sync_remote_fn):
            try:
                flow_vault_synced = bool(sync_remote_fn(force=True))
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Sync bóveda ClearKey Flow falló: {type(exc).__name__}")
        try:
            vault_keys = vault.load(force=True, sync_remote=False)
        except TypeError:
            vault_keys = vault.load(force=True)
        disney_info: Optional[Dict[str, Any]] = None
        if disney_active(force=True):
            disney = self._disney_or_none()
            if disney is not None:
                disney_info = {"refreshed": False}
                try:
                    settings_fn = getattr(disney, "refresh_settings", None)
                    if callable(settings_fn):
                        settings_fn()
                    disney_info["refreshed"] = bool(disney.refresh(force=True))
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Sync Disney falló: {type(exc).__name__}")
        dgo_info: Optional[Dict[str, Any]] = None
        dgo_channels_count = 0
        if _dgo_setting_enabled():
            dgo = self.get_dgo_resolver()
            if dgo is not None:
                dgo_info = {"synced": {"session": False, "keys": False}}
                try:
                    dgo_info["synced"] = dgo.sync_remote_snapshots(force=True)
                    dgo_channels_count = len(dgo.get_channels() or {})
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Sync DGO falló: {type(exc).__name__}")
        elif getattr(type(self), "dgo_resolver", None) is not None:
            self.close_dgo_resolver()
        _clear_m3u_cache()
        _clear_epg_gzip_cache()
        try:
            invalidate_playlist_snapshot(str(_get_cached_profile_dir()))
        except OSError:
            pass
        epg_provider = get_epg_provider()
        epg_refresh_settings = getattr(epg_provider, "refresh_settings", None)
        if callable(epg_refresh_settings):
            try:
                epg_refresh_settings()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Sync ajustes EPG falló: {type(exc).__name__}")
        epg_scheduled = epg_provider._schedule_epg_refresh(force=True)

        mappings = getattr(resolver, "_slug_mappings", {}) or {}
        channels_count = sum(
            1 for slug, meta in mappings.items()
            if not slug.startswith("clear:") and isinstance(meta, dict)
        )
        from .utils import get_addon_setting

        magma_on = get_addon_setting("magma_enabled", "true").strip().lower() not in ("false", "0", "no")
        magma = self.magma_resolver or (self.get_magma_resolver() if magma_on else None)
        if magma is not None:
            magma_reload_fn = getattr(magma, "reload", None)
            if callable(magma_reload_fn):
                magma_reload_fn()
            magma_channels_count = len(magma.get_channels()) if magma_on else 0
        else:
            magma_channels_count = 0
        sync_doc: Dict[str, Any] = {
            "status": "ok",
            "action": "sync",
            "version": APP_VERSION,
            "channels": channels_count + magma_channels_count + dgo_channels_count,
            "flow_channels": channels_count,
            "magma_channels": magma_channels_count,
            "vault_keys": vault_keys,
            "flow_vault_synced": bool(flow_vault_synced),
            "epg_refresh_scheduled": bool(epg_scheduled),
        }
        if disney_info is not None:
            sync_doc["disney"] = disney_info
        if dgo_info is not None:
            sync_doc["dgo_channels"] = dgo_channels_count
            sync_doc["dgo"] = dgo_info
        auth_status_fn = getattr(resolver, "get_auth_status", None)
        if callable(auth_status_fn):
            try:
                sync_doc["flow_auth"] = auth_status_fn()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Estado de autenticación Flow falló: {type(exc).__name__}")
        body = json.dumps(sync_doc).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache, no-store")
        self.end_headers()
        if not is_head:
            self._write_body(body)

    def _handle_request(self, is_head: bool = False) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        # Sólo el servidor real expone stop_event; una vez completado el warmup
        # (resolver ya instanciado), /playlist.m3u usa la ruta viva para reflejar
        # cambios en eventos Disney+ o settings sin reiniciar.
        if getattr(self.server, "stop_event", None) is not None:
            if (
                path == "/playlist.m3u"
                and self.resolver is None
                and type(self).resolver is None
                and self._serve_prewarm_playlist(is_head)
            ):
                return
            if (
                path in ("/epg.xml", "/epg.xml.gz")
                and self.resolver is None
                and type(self).resolver is None
                and self._serve_prewarm_epg(path, is_head)
            ):
                return
        resolver = self.resolver or self.get_resolver()

        # 1. Health / Status
        if path in ("/status", "/health"):
            from .device_profile import get_device_profile, get_hardware_info
            from .utils import get_addon_setting

            mappings = getattr(resolver, "_slug_mappings", {}) or {}
            flow_cnt = sum(1 for k in mappings if not str(k).startswith("clear:"))
            magma_on = get_addon_setting("magma_enabled", "true").strip().lower() not in ("false", "0", "no")
            magma = (self.magma_resolver or self.get_magma_resolver()) if magma_on else None
            magma_cnt = len(magma.get_channels()) if magma is not None else 0
            d_active = disney_active()
            d_linear = 0
            d_events = 0
            d_meta: Dict[str, Any] = {
                "enabled": d_active,
                "active": d_active,
                "state": "READY" if d_active else ("UNCONFIGURED" if _disney_setting_enabled() else "DISABLED"),
                "role": get_addon_setting("disney_session_role", "snapshot_reader") or "snapshot_reader",
                "bindings_count": 0,
                "catalog_age_seconds": None,
                "last_refresh_ts": 0,
            }
            if d_active:
                disney_inst = self._disney_or_none()
                if disney_inst is not None:
                    try:
                        bmap = disney_inst.get_bindings(allow_stale=True) or {}
                        for bmeta in bmap.values():
                            if isinstance(bmeta, dict) and str(bmeta.get("content_type")) == "linear":
                                d_linear += 1
                            else:
                                d_events += 1
                        d_meta["bindings_count"] = d_linear + d_events
                        st_fn = getattr(disney_inst, "get_status", None)
                        if callable(st_fn):
                            d_info = st_fn() or {}
                            if isinstance(d_info, dict):
                                if d_info.get("state"):
                                    d_meta["state"] = str(d_info["state"])
                                if d_info.get("last_explore_sync"):
                                    d_meta["last_refresh_ts"] = d_info["last_explore_sync"]
                                cat_info = d_info.get("catalog")
                                if isinstance(cat_info, dict):
                                    d_meta["catalog_age_seconds"] = cat_info.get("age_seconds")
                    except Exception:
                        pass
            vault = get_default_vault()
            vault_keys = len(getattr(vault, "_keys", {}) or {})
            vault_slugs = len(getattr(vault, "_slug_to_kid", {}) or {})
            hw = get_hardware_info()
            prof = get_device_profile()
            drm_caps = get_cached_drm_capabilities(vault_keys)
            epg_on = get_addon_setting("enable_epg", "true").strip().lower() not in ("false", "0", "no")
            epg_meta: Dict[str, Any] = {
                "enabled": epg_on,
                "source_kind": "disabled" if not epg_on else "unknown",
                "age_seconds": None,
                "fresh": False,
            }
            if epg_on:
                try:
                    epg_prov = get_epg_provider()
                    disk_path = getattr(epg_prov, "_disk_path", None)
                    disk_mtime = float(getattr(epg_prov, "_disk_mtime", 0.0) or 0.0)
                    if disk_path is not None and disk_mtime > 0:
                        epg_age = max(0, int(time.time() - disk_mtime))
                        epg_meta["source_kind"] = "disk"
                        epg_meta["age_seconds"] = epg_age
                        epg_meta["fresh"] = epg_age <= 12 * 3600
                    elif getattr(epg_prov, "_synthetic_mtime", 0.0):
                        epg_meta["source_kind"] = "synthetic"
                        epg_meta["age_seconds"] = max(0, int(time.time() - float(epg_prov._synthetic_mtime)))
                        epg_meta["fresh"] = False
                except Exception:
                    pass
            dgo_on = _dgo_setting_enabled()
            dgo_wv = _dgo_widevine_fallback_enabled() if dgo_on else False
            dgo_cnt = 0
            dgo_meta: Dict[str, Any] = {"enabled": False}
            if dgo_on:
                dgo_inst = self.get_dgo_resolver()
                if dgo_inst is not None:
                    try:
                        raw_dgo = dgo_inst.get_status()
                        dgo_meta = dict(raw_dgo) if isinstance(raw_dgo, dict) else {"enabled": True}
                        dgo_cnt = int(dgo_meta.get("channels") or len(dgo_inst.get_channels() or {}))
                    except Exception as exc:  # noqa: BLE001
                        dgo_meta = {"enabled": True, "error": type(exc).__name__}
            custom_m3u_total = 0
            try:
                custom_m3u_total = int(
                    (get_custom_m3u_manager().get_counts() or {}).get("total") or 0
                )
            except Exception as exc:  # noqa: BLE001
                log_warn(f"custom_m3u oculto en /status: {type(exc).__name__}")
            status_doc: Dict[str, Any] = {
                "status": "ok",
                "service": "service.iptv.flowproxy",
                "provider": "flow",
                "version": APP_VERSION,
                "port": int(getattr(self.server, "server_address", ("", 0))[1]),
                "profile": {
                    "tier": prof.tier,
                    "subprofile": getattr(prof, "subprofile", ""),
                    "mode_source": prof.mode_source,
                    "ram_mib": hw.ram_mib,
                    "cma_mib": hw.cma_mib,
                    "spoofed_ram": hw.spoofed_ram,
                    "platform": hw.platform,
                    "arch": hw.arch,
                    "bits": hw.bits,
                },
                "drm": {
                    "widevine_level": drm_caps["widevine_level"],
                    "clearkey_available": drm_caps["clearkey_available"],
                    "vault_keys": vault_keys,
                    "vault_slugs": vault_slugs,
                },
                "counts": {
                    "flow": flow_cnt,
                    "magma": magma_cnt,
                    "disney_linear": d_linear,
                    "disney_events": d_events,
                    "dgo": dgo_cnt,
                    "custom_m3u": custom_m3u_total,
                    "total": flow_cnt + magma_cnt + d_linear + d_events + dgo_cnt + custom_m3u_total,
                },
                "toggles": {
                    "magma_enabled": magma_on,
                    "disney_enabled": d_active,
                    "enable_dgo_backup": dgo_on,
                    "dgo_widevine_fallback": dgo_wv,
                    "enable_epg": epg_on,
                    "local_logos_only": bool(getattr(resolver, "local_logos_only", False)),
                    "prefer_fhd_wl": bool(getattr(resolver, "prefer_fhd_wl", False)),
                },
                "epg": epg_meta,
                "disney": d_meta,
                "dgo": dgo_meta,
            }
            auth_status_fn = getattr(resolver, "get_auth_status", None)
            if callable(auth_status_fn):
                try:
                    status_doc["flow_auth"] = auth_status_fn()
                except Exception:  # noqa: BLE001
                    pass
            body = json.dumps(status_doc, separators=(",", ":")).encode("utf-8")
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache, no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            if not is_head:
                self._write_body(body)
            return

        # 1b. Sync bajo demanda (RunScript force_sync)
        if path == "/sync":
            self._handle_sync(resolver, is_head=is_head)
            return

        # 1b2. ClearKey local bajo demanda para plugin de video (evita re-parsear 2.2 MB en cada clic)
        if path.startswith("/api/clearkey/"):
            origin = str(self.headers.get("Origin") or "").strip()
            if origin:
                origin_host = (urllib.parse.urlsplit(origin).hostname or "").lower()
                if origin_host not in ("127.0.0.1", "localhost", "::1"):
                    self.send_error(403, "Origin no permitido")
                    return
            raw_slug = path[len("/api/clearkey/"):]
            slug = re.sub(r"\.(mpd|m3u8)$", "", raw_slug, flags=re.IGNORECASE).strip().lower()
            if not VALID_SLUG_RE.match(slug):
                self.send_error(400, "Slug inválido")
                return
            params = urllib.parse.parse_qs(parsed.query)
            channel_id = str((params.get("channel_id") or [""])[0]).strip()
            canonical_name = str((params.get("name") or [""])[0]).strip()
            mappings = getattr(resolver, "_slug_mappings", {}) or {}
            meta = mappings.get(slug) if isinstance(mappings, dict) else None
            seed_rel = str(meta.get("seed_rel") or "") if isinstance(meta, dict) else ""
            if not canonical_name and isinstance(meta, dict):
                canonical_name = str(meta.get("canonical_name") or "")
            vault = get_default_vault()
            key_id = str(meta.get("key_id") or "") if isinstance(meta, dict) else ""
            if hasattr(vault, "get_clearkey_hex_for_channel"):
                ck = vault.get_clearkey_hex_for_channel(
                    slug,
                    seed_rel=seed_rel,
                    channel_id=channel_id,
                    canonical_name=canonical_name,
                    key_id=key_id,
                )
            else:
                ck = vault.get_clearkey_hex(slug)
            doc = {
                "slug": slug,
                "drm_legacy": f"org.w3.clearkey|{ck}" if ck else "",
                "found": bool(ck),
            }
            body = json.dumps(doc, separators=(",", ":")).encode("utf-8")
            self._send_simple(200, body, "application/json", is_head=is_head)
            return

        if path == "/api/channels":
            from .device_profile import resolve_disney_resolution
            from .utils import get_addon_setting

            params = urllib.parse.parse_qs(parsed.query)
            group_f = str((params.get("group") or [""])[0]).strip().lower()
            query_f = str((params.get("q") or [""])[0]).strip().lower()
            source_f = str((params.get("source") or [""])[0]).strip().lower()
            host_hdr = self.headers.get("Host") or f"127.0.0.1:{self.server.server_port}"
            base_url = f"http://{host_hdr}"
            encoded_ua = urllib.parse.quote(USER_AGENT, safe="/")
            flow_origin = urllib.parse.quote("https://portal.app.flow.com.ar", safe="/")
            flow_referer = urllib.parse.quote("https://portal.app.flow.com.ar/", safe="/")
            flow_headers = f"User-Agent={encoded_ua}&Origin={flow_origin}&Referer={flow_referer}"
            default_group = "[08] ENTRETENIMIENTO Y VARIEDADES"
            local_logos_only = bool(getattr(resolver, "local_logos_only", False))
            cached_logo_files: Optional[set] = None
            if local_logos_only:
                logos_dir = _get_cached_profile_dir() / "logos"
                try:
                    cached_logo_files = {
                        entry.name for entry in os.scandir(logos_dir) if entry.is_file()
                    }
                except OSError:
                    cached_logo_files = set()
            entries = []

            mappings = getattr(resolver, "_slug_mappings", {}) or {}
            vault = get_default_vault()
            if not source_f or source_f == "flow":
                epg_ids = _get_epg_ids()
                for slug, meta in sorted(mappings.items()):
                    if not isinstance(meta, dict) or str(slug).startswith("clear:"):
                        continue
                    name = str(meta.get("canonical_name") or slug.replace("-", " ").title())
                    grp = str(meta.get("group_title") or default_group)
                    if group_f and group_f not in grp.lower():
                        continue
                    if query_f and query_f not in f"{slug} {name}".lower():
                        continue
                    hdrs = str(meta.get("stream_headers") or flow_headers)
                    has_logo = self._channel_has_logo(
                        str(slug), meta.get("tvg_logo"), local_logos_only, cached_logo_files
                    )
                    seed_rel = str(meta.get("seed_rel") or "")
                    channel_id = extract_cdn_channel_id(seed_rel)
                    key_id = str(meta.get("key_id") or "")
                    drm_legacy = ""
                    if key_id:
                        if hasattr(vault, "get_clearkey_hex_for_channel"):
                            ck = vault.get_clearkey_hex_for_channel(
                                str(slug),
                                seed_rel=seed_rel,
                                channel_id=channel_id,
                                canonical_name=name,
                                key_id=key_id,
                            )
                        else:
                            ck = vault.get_clearkey_hex(key_id)
                        if ck:
                            drm_legacy = f"org.w3.clearkey|{ck}"
                    entry = {
                        "slug": str(slug),
                        "name": name,
                        "group": grp,
                        "source": "flow",
                        "logo_url": f"{base_url}/logo/{slug}" if has_logo else "",
                        "play_url": str(meta.get("direct_url") or f"{base_url}/kodi/live/{slug}.mpd"),
                        "manifest_kind": str(meta.get("manifest_type") or "mpd"),
                        "stream_headers": hdrs,
                        "manifest_headers": hdrs,
                        "tvg_id": str(meta.get("tvg_id") or epg_ids.get(slug) or slug),
                        "channel_id": channel_id,
                        "key_id": key_id,
                    }
                    if drm_legacy:
                        entry["drm_legacy"] = drm_legacy
                    entries.append(entry)

            magma_on = get_addon_setting("magma_enabled", "true").strip().lower() not in ("false", "0", "no")
            if magma_on and (not source_f or source_f == "magma"):
                magma = self.magma_resolver or self.get_magma_resolver()
                m_headers = magma.get_stream_headers()
                for slug, meta in sorted((magma.get_channels() or {}).items()):
                    if slug in mappings or not isinstance(meta, dict) or meta.get("enabled") is False:
                        continue
                    name = str(meta.get("canonical_name") or slug.replace("-", " ").title())
                    grp = str(meta.get("group_title") or "[17] MAGMA")
                    if group_f and group_f not in grp.lower():
                        continue
                    if query_f and query_f not in f"{slug} {name}".lower():
                        continue
                    has_logo = self._channel_has_logo(
                        str(slug), meta.get("tvg_logo"), local_logos_only, cached_logo_files
                    )
                    entries.append({
                        "slug": str(slug),
                        "name": name,
                        "group": grp,
                        "source": "magma",
                        "logo_url": f"{base_url}/logo/{slug}" if has_logo else "",
                        "play_url": f"{base_url}/kodi/magma/{slug}.m3u8",
                        "manifest_kind": "hls",
                        "stream_headers": m_headers,
                        "manifest_headers": m_headers,
                        "tvg_id": str(slug),
                    })

            if disney_active() and (not source_f or source_f == "disney"):
                disney_inst = self._disney_or_none()
                if disney_inst is not None:
                    res_str, max_bw = resolve_disney_resolution(
                        get_addon_setting("disney_max_resolution", "auto")
                    )
                    for bid, meta in sorted((disney_inst.get_bindings(allow_stale=True) or {}).items()):
                        if not isinstance(meta, dict) or not DISNEY_BINDING_RE.match(str(bid)):
                            continue
                        linear = str(meta.get("content_type")) == "linear"
                        grp = _DISNEY_GROUP_LINEAR if linear else _DISNEY_GROUP_EVENTS
                        name = str(meta.get("title") or bid)
                        if group_f and group_f not in grp.lower():
                            continue
                        if query_f and query_f not in f"{bid} {name}".lower():
                            continue
                        lslug = _disney_logo_slug(meta, str(bid))
                        has_disney_logo = lslug is not None
                        if has_disney_logo and local_logos_only:
                            d_logo_url = (
                                mappings.get(lslug, {}).get("tvg_logo")
                                if isinstance(mappings, dict)
                                else None
                            )
                            d_hash = (
                                hashlib.sha256(d_logo_url.encode("utf-8")).hexdigest()
                                if isinstance(d_logo_url, str) and d_logo_url.startswith("https://")
                                else ""
                            )
                            has_disney_logo = cached_logo_files is not None and (
                                (bool(d_hash) and f"{d_hash}.img" in cached_logo_files)
                                or f"{lslug}.img" in cached_logo_files
                            )
                        entries.append({
                            "slug": str(bid),
                            "name": name,
                            "group": grp,
                            "source": "disney",
                            "logo_url": f"{base_url}/logo/{lslug}" if has_disney_logo else "",
                            "play_url": f"{base_url}/disney/live/{bid}.m3u8",
                            "manifest_kind": "hls",
                            "license_type": "com.widevine.alpha",
                            "license_key": f"{base_url}/disney/license/{bid}|Content-Type=application/octet-stream|R{{SSM}}|",
                            "max_bandwidth": int(max_bw),
                            "max_resolution": res_str,
                            "tvg_id": str(bid),
                        })

            if _dgo_setting_enabled() and (not source_f or source_f == "dgo"):
                dgo_inst = self.get_dgo_resolver()
                if dgo_inst is not None:
                    dgo_wv = _dgo_widevine_fallback_enabled()
                    mk_ck = getattr(dgo_inst, "make_clearkey_checker", None)
                    dgo_ck_check = (
                        mk_ck()
                        if callable(mk_ck)
                        else getattr(dgo_inst, "has_clearkey_for_slug", lambda _s: False)
                    )
                    for slug, meta in sorted((dgo_inst.get_channels() or {}).items()):
                        if not isinstance(meta, dict) or meta.get("enabled") is False:
                            continue
                        name = str(meta.get("name") or slug.replace("-", " ").title())
                        grp = _DGO_GROUP_BACKUP
                        if group_f and group_f not in grp.lower():
                            continue
                        if query_f and query_f not in f"{slug} {name}".lower():
                            continue
                        lslug = str(meta.get("logo_slug") or meta.get("flow_slug") or "")
                        lmeta = mappings.get(lslug) if lslug and isinstance(mappings, dict) else None
                        dgo_logo_url = lmeta.get("tvg_logo") if isinstance(lmeta, dict) else None
                        has_logo = bool(lslug) and self._channel_has_logo(
                            lslug, dgo_logo_url, local_logos_only, cached_logo_files
                        )
                        mtype = str(meta.get("manifest_type") or "dash").lower()
                        entry: Dict[str, Any] = {
                            "slug": str(slug),
                            "name": name,
                            "group": grp,
                            "source": "dgo",
                            "logo_url": f"{base_url}/logo/{lslug}" if has_logo else "",
                            "tvg_id": str(meta.get("tvg_id") or slug),
                        }
                        if mtype == "hls":
                            entry["play_url"] = f"{base_url}/dgo/live/{slug}.m3u8"
                            entry["manifest_kind"] = "hls"
                            entry["stream_headers"] = _DGO_STREAM_HEADERS
                            entry["manifest_headers"] = _DGO_STREAM_HEADERS
                        else:
                            use_wv = dgo_wv and not bool(dgo_ck_check(slug))
                            entry["manifest_kind"] = "mpd"
                            entry["stream_headers"] = _DGO_STREAM_HEADERS
                            entry["manifest_headers"] = _DGO_STREAM_HEADERS
                            if use_wv:
                                entry["play_url"] = f"{base_url}/dgo/live/{slug}.mpd?drm=widevine"
                                entry["license_type"] = "com.widevine.alpha"
                                entry["license_key"] = (
                                    f"{base_url}/dgo/license/{slug}"
                                    "|Content-Type=application/octet-stream|R{SSM}|"
                                )
                            else:
                                entry["play_url"] = f"{base_url}/dgo/live/{slug}.mpd"
                                entry["drm_legacy"] = f"org.w3.clearkey|{base_url}/dgo/license/{slug}"
                        entries.append(entry)

            body = json.dumps({"channels": entries}, separators=(",", ":"), default=str).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache, no-store")
            self.end_headers()
            if not is_head:
                self._write_body(body)
            return

        # 1c. Disney+ (v1.6.0)
        if path == "/disney/status":
            self._handle_disney_status(is_head=is_head)
            return
        if path.startswith("/disney/live/"):
            self._handle_disney_live(path[len("/disney/live/"):], is_head=is_head)
            return

        # 1d. DGO Backup (v2.1.0, opt-in)
        if path == "/dgo/status":
            self._handle_dgo_status(is_head=is_head)
            return
        if path.startswith("/dgo/live/"):
            self._handle_dgo_live(path[len("/dgo/live/"):], parsed.query, is_head=is_head)
            return

        # 2. EPG nativo Flow (/epg.xml, /epg.xml.gz, /epg) con streaming en chunks de 64 KB
        if path in ("/epg.xml", "/epg.xml.gz", "/epg"):
            self._serve_epg(path, is_head=is_head)
            return

        # 3. M3U Playlist Flow (/playlist.m3u, /channels.m3u, etc.)
        if path.endswith(".m3u"):
            self._serve_m3u(resolver, is_head=is_head)
            return

        # 4. Stream MPD Flow (/kodi/live/{slug}.mpd, /flow/live/{slug}.mpd)
        if "/kodi/live/" in path or "/flow/live/" in path:
            self.close_connection = True
            prefix = "/kodi/live/" if "/kodi/live/" in path else "/flow/live/"
            raw_slug = path.split(prefix)[-1]
            slug = re.sub(r"\.(mpd|m3u8)$", "", raw_slug, flags=re.IGNORECASE).strip().lower()
            if not VALID_SLUG_RE.match(slug):
                log_warn(f"Slug inválido en ruta de stream: {slug!r}")
                self.send_error(400, "Slug inválido")
                return

            # R7.1: usar siempre 302 clásico para que libcurl de Kodi descargue el
            # MPD directo del CDN sin que Python pollee NEA-CDN-SW cada 2s.
            try:
                target_url = resolver.resolve_stream(slug)
                self.send_response(302)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.end_headers()
            except ValueError as err:
                log_warn(f"Stream no encontrado ({slug}, {self._mapping_host(resolver, slug)}): {err}")
                self.send_error(404, str(err))
            except Exception as err:
                log_warn(f"Error resolviendo stream {slug} ({self._mapping_host(resolver, slug)}): {err}")
                self.send_error(503, f"Error resolviendo stream Flow: {err}")
            return

        # 4b-seg. Proxy de segmentos HLS Magma (/kodi/magma/seg?u=<url>[&s=<slug>])
        if path == "/kodi/magma/seg":
            self.close_connection = True
            params = urllib.parse.parse_qs(parsed.query)
            target = str((params.get("u") or [""])[0]).strip()
            raw_seg_slug = str((params.get("s") or [""])[0]).strip().lower()
            seg_slug = raw_seg_slug if (raw_seg_slug and VALID_SLUG_RE.match(raw_seg_slug)) else ""
            if not target or not is_allowed_magma_segment_url(target):
                self.send_error(403, "URL de segmento Magma no permitida")
                return
            stop_ev = getattr(self.server, "stop_event", None)
            if stop_ev is not None and stop_ev.is_set():
                self.send_error(503, "Servidor cerrándose")
                return
            seg_slots = getattr(self.server, "_magma_seg_slots", None)
            if seg_slots is not None and not seg_slots.acquire(timeout=0.25):
                self.send_response(503)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", "0")
                self.send_header("Retry-After", "1")
                self.send_header("Connection", "close")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                return

            upstream = None
            headers_sent = False
            expected_clen: Optional[int] = None
            bytes_sent = 0
            registered_socks = []
            unreg_fn = getattr(self.server, "unregister_upstream_socket", None)
            reg_fn = getattr(self.server, "register_upstream_socket", None)
            magma = self.magma_resolver or self.get_magma_resolver()
            try:
                if stop_ev is not None and stop_ev.is_set():
                    self.send_error(503, "Servidor cerrándose")
                    return
                req_range = self.headers.get("Range") if getattr(self, "headers", None) is not None else None

                def _on_upstream_sock(sock: Any) -> None:
                    if sock is not None:
                        registered_socks.append(sock)
                        if callable(reg_fn):
                            reg_fn(sock)

                upstream = magma.open_segment_stream(
                    target,
                    range_header=req_range,
                    method="HEAD" if is_head else "GET",
                    on_socket=_on_upstream_sock,
                )
                up_status = int(getattr(upstream, "status", 200) or 200)
                up_hdrs = getattr(upstream, "headers", None)
                ctype = (up_hdrs.get("Content-Type") if up_hdrs is not None else None) or "video/mp2t"
                clen_raw = up_hdrs.get("Content-Length") if up_hdrs is not None else None
                clen_str = str(clen_raw).strip() if clen_raw is not None else ""
                crange_raw = up_hdrs.get("Content-Range") if up_hdrs is not None else None
                accept_ranges_raw = up_hdrs.get("Accept-Ranges") if up_hdrs is not None else None
                resp_status = 206 if up_status == 206 else 200

                if is_head:
                    self.send_response(resp_status)
                    self.send_header("Content-Type", str(ctype))
                    if clen_str.isdigit():
                        self.send_header("Content-Length", clen_str)
                    if resp_status == 206 and crange_raw:
                        self.send_header("Content-Range", str(crange_raw).strip())
                    self.send_header(
                        "Accept-Ranges",
                        str(accept_ranges_raw).strip() if accept_ranges_raw else "bytes",
                    )
                    self.send_header("Connection", "close")
                    self.send_header("Cache-Control", "no-cache, no-store")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    headers_sent = True
                    return

                first_chunk = upstream.read(64 * 1024)
                if not first_chunk:
                    raise MagmaUnavailableError("Segmento Magma vacío")
                if clen_str.isdigit() and int(clen_str) >= len(first_chunk):
                    expected_clen = int(clen_str)

                self.send_response(resp_status)
                self.send_header("Content-Type", str(ctype))
                if expected_clen is not None:
                    self.send_header("Content-Length", str(expected_clen))
                if resp_status == 206 and crange_raw:
                    self.send_header("Content-Range", str(crange_raw).strip())
                self.send_header(
                    "Accept-Ranges",
                    str(accept_ranges_raw).strip() if accept_ranges_raw else "bytes",
                )
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                headers_sent = True
                if not self._write_body(first_chunk):
                    return
                bytes_sent += len(first_chunk)
                while True:
                    if stop_ev is not None and stop_ev.is_set():
                        break
                    chunk = upstream.read(64 * 1024)
                    if not chunk:
                        break
                    if not self._write_body(chunk):
                        break
                    bytes_sent += len(chunk)
            except CLIENT_DISCONNECT_ERRORS:
                self.close_connection = True
                if not headers_sent:
                    self.send_error(502, "Timeout o desconexión en segmento Magma")
            except MagmaUnavailableError as err:
                if seg_slug and getattr(err, "status_code", None) in (403, 404, 410):
                    magma.evict_cache(seg_slug)
                if not headers_sent:
                    self.send_error(503, str(err))
                else:
                    self.close_connection = True
            except ValueError as err:
                if not headers_sent:
                    self.send_error(403, str(err))
                else:
                    self.close_connection = True
            except Exception as err:  # noqa: BLE001
                if not headers_sent:
                    log_warn(f"Error streameando segmento Magma: {type(err).__name__}")
                    self.send_error(502, "Error streameando segmento Magma")
                else:
                    self.close_connection = True
            finally:
                if headers_sent and not is_head and expected_clen and bytes_sent != expected_clen:
                    client_sock = getattr(self, "connection", None)
                    if client_sock is not None:
                        try:
                            client_sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                if callable(unreg_fn):
                    for sock in registered_socks:
                        unreg_fn(sock)
                if upstream is not None:
                    try:
                        upstream.close()
                    except Exception:
                        pass
                if seg_slots is not None:
                    seg_slots.release()
            return

        # 4b. Stream HLS Magma on-demand (/kodi/magma/{slug}.m3u8)
        if "/kodi/magma/" in path:
            self.close_connection = True
            raw_slug = path.split("/kodi/magma/")[-1]
            slug = re.sub(r"\.(mpd|m3u8)$", "", raw_slug, flags=re.IGNORECASE).strip().lower()
            if not VALID_SLUG_RE.match(slug):
                log_warn(f"Slug inválido en ruta Magma: {slug!r}")
                self.send_error(400, "Slug inválido")
                return
            magma = self.magma_resolver or self.get_magma_resolver()
            host_hdr = self.headers.get("Host") or f"127.0.0.1:{getattr(self.server, 'server_port', 18080)}"
            base_url = f"http://{host_hdr}"
            try:
                playlist_text = magma.fetch_playlist(
                    slug, segment_proxy_prefix=f"{base_url}/kodi/magma/seg?u="
                )
                self._send_simple(
                    200,
                    playlist_text.encode("utf-8"),
                    "application/vnd.apple.mpegurl; charset=utf-8",
                    is_head=is_head,
                    extra={"Connection": "close"},
                )
            except ValueError as err:
                log_warn(f"Stream Magma no encontrado ({slug}): {err}")
                self.send_error(404, str(err))
            except (MagmaUnavailableError, RuntimeError, Exception) as err:  # noqa: BLE001
                log_warn(f"Error resolviendo stream Magma {slug}: {type(err).__name__}")
                self.send_error(503, f"Error resolviendo stream Magma: {err}")
            return

        # 5. Stream sin cifrado con manifiesto sanitizado (/kodi/clear/{slug}.mpd)
        if "/kodi/clear/" in path:
            raw_slug = path.split("/kodi/clear/")[-1]
            slug = re.sub(r"\.(mpd|m3u8)$", "", raw_slug, flags=re.IGNORECASE).strip().lower()
            if slug.startswith("clear:"):
                slug = slug[6:]
            if not VALID_SLUG_RE.match(slug):
                log_warn(f"Slug inválido en ruta sin cifrado: {slug!r}")
                self.send_error(400, "Slug inválido")
                return
            try:
                manifest_bytes, _ = resolver.fetch_clear_manifest(slug)
                self.send_response(200)
                self.send_header("Content-Type", "application/dash+xml")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Content-Length", str(len(manifest_bytes)))
                self.end_headers()
                if not is_head:
                    self._write_body(manifest_bytes)
            except ValueError as err:
                log_warn(f"Manifiesto sin cifrado no encontrado ({slug}, {self._mapping_host(resolver, slug)}): {err}")
                self.send_error(404, str(err))
            except Exception as err:
                log_warn(f"Error obteniendo manifiesto sin cifrado ({slug}, {self._mapping_host(resolver, slug)}): {err}")
                self.send_error(503, f"Error obteniendo MPD: {err}")
            return

        # 6. Logos locales en caché (/logo/{slug}[.png|.jpg|.webp|.img])
        if path.startswith("/logo/"):
            self.close_connection = True
            raw_slug = path[len("/logo/"):]
            slug = re.sub(
                r"\.(png|jpe?g|webp|img)$",
                "",
                raw_slug,
                flags=re.IGNORECASE,
            ).strip().lower()
            if not VALID_SLUG_RE.match(slug):
                log_warn(f"Slug inválido en ruta de logo: {slug!r}")
                self.send_error(400, "Slug inválido")
                return
            self._serve_logo(slug, resolver, is_head=is_head)
            return

        self.send_error(404, "Ruta no encontrada")

    # -- Disney+ ----------------------------------------------------------
    def _send_simple(
        self,
        code: int,
        body: bytes,
        content_type: str,
        is_head: bool = False,
        extra: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache, no-store")
        if content_type != "application/json" and (extra is None or extra.get("access-control-allow-origin") != ""):
            self.send_header("Access-Control-Allow-Origin", "*")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not is_head and body:
            self._write_body(body)

    def _handle_disney_status(self, is_head: bool = False) -> None:
        """Estado Disney+. Sin sesión/habilitado no instancia nada (silencioso, sin red)."""
        doc: Dict[str, Any] = {"status": "ok", "version": APP_VERSION}
        disney = self._disney_or_none()
        if disney is None:
            enabled = _disney_setting_enabled()
            doc["enabled"] = enabled
            doc["state"] = "UNCONFIGURED" if enabled else "DISABLED"
        else:
            doc["enabled"] = True
            try:
                status_fn = getattr(disney, "get_status", None)
                info = status_fn() if callable(status_fn) else {}
                if isinstance(info, dict):
                    for key, value in info.items():
                        if key not in ("access_token", "refresh_token", "rights_context"):
                            doc[key] = value
            except Exception as exc:  # noqa: BLE001
                doc["state"] = "ERROR"
                doc["error"] = type(exc).__name__
        body = json.dumps(doc, default=str).encode("utf-8")
        self._send_simple(200, body, "application/json", is_head=is_head)

    def _handle_disney_live(self, raw: str, is_head: bool = False) -> None:
        binding = re.sub(r"\.m3u8$", "", raw, flags=re.IGNORECASE).strip()
        if not DISNEY_BINDING_RE.match(binding):
            self.send_error(400, "Binding inválido")
            return
        disney = self._disney_or_none()
        if disney is None:
            self.send_error(404, "Disney+ no configurado")
            return
        if is_head:
            # HEAD nunca consume una sesión de playback upstream: sólo valida el binding local.
            try:
                known = binding in (disney.get_bindings(allow_stale=True) or {})
            except Exception:  # noqa: BLE001
                known = False
            if not known:
                self.send_error(404, "Binding Disney no encontrado")
                return
            self._send_simple(
                200, b"", "application/vnd.apple.mpegurl; charset=utf-8", is_head=True
            )
            return
        try:
            target_url = disney.resolve_stream(binding)
        except ValueError as err:
            self.send_error(404, str(err) or "Binding Disney no encontrado")
            return
        except Exception as err:  # noqa: BLE001
            log_warn(f"Error resolviendo Disney {binding}: {type(err).__name__}")
            self.send_error(503, "Error resolviendo stream Disney+")
            return
        self.close_connection = True
        self.send_response(302)
        self.send_header("Location", target_url)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.end_headers()

    def _handle_disney_license(self, raw_binding: str) -> None:
        binding = raw_binding.strip()
        if not DISNEY_BINDING_RE.match(binding):
            self.send_error(400, "Binding inválido")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0:
            self.send_error(400, "Challenge de licencia vacío o inválido")
            return
        if length > DISNEY_LICENSE_MAX_BYTES:
            self.close_connection = True  # cuerpo sin leer: no reutilizar el socket
            self.send_response(413)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            return
        try:
            challenge = self.rfile.read(length)
        except CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True
            return
        if len(challenge) != length:
            self.close_connection = True
            self.send_error(400, "Cuerpo incompleto")
            return
        disney = self._disney_or_none()
        if disney is None:
            self.send_error(404, "Disney+ no configurado")
            return
        try:
            status, resp_body, resp_headers = disney.proxy_license(binding, challenge)
        except ValueError as err:
            self.send_error(404, str(err) or "Binding Disney no encontrado")
            return
        except Exception as err:  # noqa: BLE001
            log_warn(f"Error de licencia Disney ({binding}): {type(err).__name__}")
            self.send_error(502, "Error de licencia Disney+")
            return
        ctype = "application/octet-stream"
        if isinstance(resp_headers, dict):
            for key, value in resp_headers.items():
                if str(key).lower() == "content-type" and value:
                    ctype = str(value)
                    break
        self.close_connection = True
        self._send_simple(
            int(status),
            bytes(resp_body or b""),
            ctype,
            extra={"Connection": "close"},
        )

    # -- DGO Backup (v2.1.0, opt-in) --------------------------------------
    def _handle_dgo_status(self, is_head: bool = False) -> None:
        """Estado DGO saneado. Si está deshabilitado devuelve {"enabled": false} sin instanciar."""
        if not _dgo_setting_enabled():
            self._send_simple(200, b'{"enabled":false}', "application/json", is_head=is_head)
            return
        dgo = self.get_dgo_resolver()
        if dgo is None:
            self._send_simple(200, b'{"enabled":false}', "application/json", is_head=is_head)
            return
        doc: Dict[str, Any] = {"enabled": True, "version": APP_VERSION}
        try:
            info = dgo.get_status()
            if isinstance(info, dict):
                secret_keys = {
                    "id_token",
                    "refresh_token",
                    "access_token",
                    "oauth_basic_auth",
                    "oauth_api_key",
                    "profile_token",
                    "authorization",
                }
                for key, value in info.items():
                    if str(key).lower() not in secret_keys:
                        doc[key] = value
        except Exception as exc:  # noqa: BLE001
            doc["error"] = type(exc).__name__
        body = json.dumps(doc, separators=(",", ":"), default=str).encode("utf-8")
        self._send_simple(200, body, "application/json", is_head=is_head)

    def _handle_dgo_live(self, raw: str, query_str: str = "", is_head: bool = False) -> None:
        lower_raw = raw.strip().lower()
        if lower_raw.endswith(".mpd"):
            ext = "mpd"
            slug = lower_raw[:-4].strip()
        elif lower_raw.endswith(".m3u8"):
            ext = "m3u8"
            slug = lower_raw[:-5].strip()
        else:
            self.send_error(404, "Ruta DGO no encontrada")
            return
        if not VALID_SLUG_RE.match(slug):
            self.send_error(400, "Slug DGO inválido")
            return
        dgo = self.get_dgo_resolver()
        if dgo is None:
            self.send_error(404, "DGO backup deshabilitado")
            return

        if ext == "m3u8":
            if is_head:
                if slug not in (dgo.get_channels() or {}):
                    self.send_error(404, "Canal DGO no encontrado")
                    return
                self._send_simple(
                    200, b"", "application/vnd.apple.mpegurl; charset=utf-8", is_head=True
                )
                return
            try:
                target_url = dgo.resolve_stream_url(slug, manifest_type="hls")
            except ValueError as err:
                self.send_error(404, str(err) or "Canal DGO no encontrado")
                return
            except Exception as err:  # noqa: BLE001
                log_warn(f"Error resolviendo HLS DGO ({slug}): {type(err).__name__}")
                self.send_error(503, "Error resolviendo stream HLS DGO")
                return
            self.send_response(302)
            self.send_header("Location", target_url)
            self.send_header("Content-Length", "0")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-cache, no-store")
            self.end_headers()
            return

        params = urllib.parse.parse_qs(query_str)
        req_drm = str((params.get("drm") or [""])[0]).strip().lower()
        if req_drm == "widevine":
            if not _dgo_widevine_fallback_enabled():
                self.send_error(403, "Widevine fallback deshabilitado")
                return
            prefer_clearkey = False
        else:
            prefer_clearkey = True

        if is_head:
            ch = (dgo.get_channels() or {}).get(slug)
            if not ch or str(ch.get("manifest_type") or "dash").lower() != "dash":
                self.send_error(404, "Canal DGO DASH no encontrado")
                return
            self._send_simple(200, b"", "application/dash+xml", is_head=True)
            return

        try:
            mpd_bytes = dgo.get_manifest(slug, prefer_clearkey=prefer_clearkey)
        except ValueError as err:
            self.send_error(404, str(err) or "Canal DGO no encontrado")
            return
        except Exception as err:  # noqa: BLE001
            log_warn(f"Error obteniendo MPD DGO ({slug}): {type(err).__name__}")
            self.send_error(503, "Error obteniendo manifiesto DGO")
            return
        self._send_simple(200, bytes(mpd_bytes), "application/dash+xml", is_head=False)

    def _handle_dgo_license(self, raw_slug: str) -> None:
        slug = raw_slug.strip().lower()
        if not VALID_SLUG_RE.match(slug):
            self.send_error(400, "Slug DGO inválido")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0:
            self.send_error(400, "Cuerpo de licencia DGO vacío o inválido")
            return
        if length > DGO_LICENSE_MAX_BYTES:
            self.close_connection = True
            self.send_response(413)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            return
        try:
            body = self.rfile.read(length)
        except CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True
            return
        if len(body) != length:
            self.close_connection = True
            self.send_error(400, "Cuerpo incompleto")
            return
        dgo = self.get_dgo_resolver()
        if dgo is None:
            self.send_error(404, "DGO backup deshabilitado")
            return
        try:
            status, resp_body, resp_headers = dgo.handle_license_request(
                slug, body, widevine_fallback=_dgo_widevine_fallback_enabled()
            )
        except ValueError as err:
            self.send_error(404, str(err) or "Canal DGO no encontrado")
            return
        except Exception as err:  # noqa: BLE001
            log_warn(f"Error de licencia DGO ({slug}): {type(err).__name__}")
            self.send_error(502, "Error de licencia DGO")
            return
        ctype = "application/octet-stream"
        if isinstance(resp_headers, dict):
            for key, value in resp_headers.items():
                if str(key).lower() == "content-type" and value:
                    ctype = str(value)
                    break
        self.close_connection = True
        self._send_simple(
            int(status),
            bytes(resp_body or b""),
            ctype,
            extra={"Connection": "close"},
        )

    @staticmethod
    def _dgo_m3u_lines(
        base_url: str,
        dgo_channels: Dict[str, Dict[str, Any]],
        widevine_fallback: bool,
        clearkey_check: Optional[Callable[[str], bool]],
        local_logos_only: bool,
        cached_logo_files: Optional[set],
        mappings: Optional[dict] = None,
    ) -> list:
        def _sort_key(item: Tuple[str, Dict[str, Any]]) -> Tuple[str, str]:
            slug, meta = item
            return (str(meta.get("name") or slug).casefold(), slug)

        lines: list = []
        for slug, meta in sorted(dgo_channels.items(), key=_sort_key):
            if not isinstance(meta, dict) or meta.get("enabled") is False:
                continue
            if not VALID_SLUG_RE.match(str(slug)):
                continue
            name = str(meta.get("name") or slug.replace("-", " ").title())
            tvg_id = str(meta.get("tvg_id") or slug)
            logo_attr = ""
            lslug = str(meta.get("logo_slug") or meta.get("flow_slug") or "")
            if lslug:
                lmeta = mappings.get(lslug) if isinstance(mappings, dict) else None
                logo_url = lmeta.get("tvg_logo") if isinstance(lmeta, dict) else None
                has_logo = isinstance(logo_url, str) and logo_url.startswith("https://")
                if has_logo and local_logos_only and cached_logo_files is not None:
                    url_hash = hashlib.sha256(logo_url.encode("utf-8")).hexdigest()
                    has_logo = (
                        f"{url_hash}.img" in cached_logo_files
                        or f"{lslug}.img" in cached_logo_files
                    )
                elif not has_logo and cached_logo_files is not None and f"{lslug}.img" in cached_logo_files:
                    has_logo = True
                if has_logo:
                    logo_attr = f' tvg-logo="{_escape_attr(base_url)}/logo/{_escape_attr(lslug)}"'
            lines.append(
                f'#EXTINF:-1 tvg-id="{_escape_attr(tvg_id)}" tvg-name="{_escape_attr(name)}"'
                f' group-title="{_DGO_GROUP_BACKUP}"{logo_attr},{_escape_attr(name)}'
            )
            mtype = str(meta.get("manifest_type") or "dash").lower()
            if mtype == "hls":
                lines.append("#KODIPROP:inputstream=inputstream.adaptive")
                lines.append("#KODIPROP:inputstream.adaptive.manifest_type=hls")
                lines.append("#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd")
                lines.append(f"#KODIPROP:inputstream.adaptive.stream_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"#KODIPROP:inputstream.adaptive.manifest_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"{base_url}/dgo/live/{slug}.m3u8")
                continue
            has_ck = bool(clearkey_check(slug)) if callable(clearkey_check) else False
            lines.append("#KODIPROP:inputstream=inputstream.adaptive")
            lines.append("#KODIPROP:inputstream.adaptive.manifest_type=mpd")
            lines.append("#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd")
            if widevine_fallback and not has_ck:
                lines.append("#KODIPROP:inputstream.adaptive.license_type=com.widevine.alpha")
                lines.append(
                    f"#KODIPROP:inputstream.adaptive.license_key="
                    f"{base_url}/dgo/license/{slug}|Content-Type=application/octet-stream|R{{SSM}}|"
                )
                lines.append(f"#KODIPROP:inputstream.adaptive.stream_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"#KODIPROP:inputstream.adaptive.manifest_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"{base_url}/dgo/live/{slug}.mpd?drm=widevine")
            else:
                lines.append(
                    f"#KODIPROP:inputstream.adaptive.drm_legacy="
                    f"org.w3.clearkey|{base_url}/dgo/license/{slug}"
                )
                lines.append(f"#KODIPROP:inputstream.adaptive.stream_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"#KODIPROP:inputstream.adaptive.manifest_headers={_DGO_STREAM_HEADERS}")
                lines.append(f"{base_url}/dgo/live/{slug}.mpd")
        return lines

    @staticmethod
    def _disney_m3u_lines(
        base_url: str,
        bindings: Dict[str, Dict[str, Any]],
        max_resolution: str,
        local_logos_only: bool,
        cached_logo_files: Optional[set],
        mappings: Optional[dict] = None,
    ) -> list:
        def _key(item: Tuple[str, Dict[str, Any]]) -> Tuple[str, str, str]:
            bid, meta = item
            linear = str(meta.get("content_type")) == "linear"
            return (
                _DISNEY_GROUP_LINEAR if linear else _DISNEY_GROUP_EVENTS,
                str(meta.get("title") or bid).casefold(),
                bid,
            )

        from .device_profile import resolve_disney_resolution

        res, max_bw = resolve_disney_resolution(
            max_resolution if max_resolution in ("720p30", "720p", "1080p") else "auto"
        )
        lines: list = []
        for bid, meta in sorted(bindings.items(), key=_key):
            if not DISNEY_BINDING_RE.match(bid):
                continue
            linear = str(meta.get("content_type")) == "linear"
            group = _DISNEY_GROUP_LINEAR if linear else _DISNEY_GROUP_EVENTS
            title = str(meta.get("title") or "Evento Disney+")
            logo_attr = ""
            slug = _disney_logo_slug(meta, bid)
            if slug is not None:
                has_logo = True
                if local_logos_only:
                    logo_url = (mappings or {}).get(slug, {}).get("tvg_logo") if isinstance(mappings, dict) else None
                    url_hash = (
                        hashlib.sha256(logo_url.encode("utf-8")).hexdigest()
                        if isinstance(logo_url, str) and logo_url.startswith("https://")
                        else ""
                    )
                    has_logo = cached_logo_files is not None and (
                        (bool(url_hash) and f"{url_hash}.img" in cached_logo_files)
                        or f"{slug}.img" in cached_logo_files
                    )
                if has_logo:
                    logo_attr = f' tvg-logo="{_escape_attr(base_url)}/logo/{slug}"'
            lines.append(
                f'#EXTINF:-1 tvg-id="{_escape_attr(bid)}" tvg-name="{_escape_attr(title)}"'
                f' group-title="{group}"{logo_attr},{_escape_attr(title)}'
            )
            lines.append("#KODIPROP:inputstream=inputstream.adaptive")
            lines.append("#KODIPROP:mimetype=application/vnd.apple.mpegurl")
            lines.append("#KODIPROP:inputstream.adaptive.manifest_type=hls")
            lines.append("#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd")
            lines.append(f"#KODIPROP:inputstream.adaptive.chooser_bandwidth_max={max_bw}")
            lines.append("#KODIPROP:inputstream.adaptive.license_type=com.widevine.alpha")
            lines.append(
                f"#KODIPROP:inputstream.adaptive.license_key="
                f"{base_url}/disney/license/{bid}|Content-Type=application/octet-stream|R{{SSM}}|"
            )
            lines.append(f"#KODIPROP:inputstream.adaptive.chooser_resolution_max={res}")
            lines.append(f"#KODIPROP:inputstream.adaptive.chooser_resolution_secure_max={res}")
            lines.append(f"{base_url}/disney/live/{bid}.m3u8")
        return lines

    @staticmethod
    def _channel_has_logo(
        slug: str,
        logo_url: Any,
        local_logos_only: bool,
        cached_logo_files: Optional[set],
    ) -> bool:
        has_logo = isinstance(logo_url, str) and logo_url.startswith("https://")
        if has_logo and local_logos_only and cached_logo_files is not None:
            url_hash = hashlib.sha256(logo_url.encode("utf-8")).hexdigest()
            return (f"{url_hash}.img" in cached_logo_files) or (f"{slug}.img" in cached_logo_files)
        if not has_logo and cached_logo_files is not None and f"{slug}.img" in cached_logo_files:
            return True
        return has_logo

    @staticmethod
    def _build_m3u_payload(
        base_url: str,
        mappings: dict,
        vault,
        epg_ids: dict,
        local_logos_only: bool = False,
        cached_logo_files: Optional[set] = None,
        magma_channels: Optional[dict] = None,
        magma_stream_headers: Optional[str] = None,
        disney_bindings: Optional[Dict[str, Dict[str, Any]]] = None,
        disney_max_resolution: str = "720p",
        dgo_channels: Optional[Dict[str, Dict[str, Any]]] = None,
        dgo_widevine_fallback: bool = False,
        dgo_clearkey_check: Optional[Callable[[str], bool]] = None,
        custom_m3u_lines: Optional[List[str]] = None,
    ) -> Tuple[bytes, str]:
        lines = [f'#EXTM3U x-tvg-url="{_escape_attr(base_url)}/epg.xml.gz"']
        encoded_ua = urllib.parse.quote(USER_AGENT, safe="/")
        flow_origin = urllib.parse.quote("https://portal.app.flow.com.ar", safe="/")
        flow_referer = urllib.parse.quote("https://portal.app.flow.com.ar/", safe="/")
        stream_headers = f"User-Agent={encoded_ua}&Origin={flow_origin}&Referer={flow_referer}"
        default_group_title = "[08] ENTRETENIMIENTO Y VARIEDADES"

        def _sort_key(item: tuple[str, dict]) -> tuple[str, str, str]:
            slug, meta = item
            canonical = meta.get("canonical_name") or slug.replace("-", " ").title()
            group_title = meta.get("group_title") or default_group_title
            return (group_title, canonical.casefold(), slug)

        def _has_channel_logo(slug: str, meta: dict) -> bool:
            return FlowProxyHandler._channel_has_logo(
                slug, meta.get("tvg_logo"), local_logos_only, cached_logo_files
            )

        for slug, meta in sorted(mappings.items(), key=_sort_key):
            if slug.startswith("clear:"):
                continue
            canonical = meta.get("canonical_name") or slug.replace("-", " ").title()
            group_title = meta.get("group_title") or default_group_title
            tvg_id = meta.get("tvg_id") or epg_ids.get(slug) or slug
            manifest_type = meta.get("manifest_type") or "mpd"
            entry_headers = meta.get("stream_headers") or stream_headers
            target_url = meta.get("direct_url") or f"{base_url}/kodi/live/{slug}.mpd"
            seed_rel = str(meta.get("seed_rel") or "")
            key_id = str(meta.get("key_id") or "")
            if hasattr(vault, "get_kodiprop_for_channel"):
                ck_prop = vault.get_kodiprop_for_channel(
                    slug,
                    seed_rel=seed_rel,
                    channel_id=extract_cdn_channel_id(seed_rel),
                    canonical_name=canonical,
                    key_id=key_id,
                )
            else:
                ck_prop = vault.get_kodiprop(slug)
            has_logo = _has_channel_logo(slug, meta)
            logo_attr = (
                f' tvg-logo="{_escape_attr(base_url)}/logo/{_escape_attr(slug)}"'
                if has_logo
                else ""
            )
            lines.append(
                f'#EXTINF:-1 tvg-id="{_escape_attr(tvg_id)}" tvg-name="{_escape_attr(canonical)}"'
                f' group-title="{_escape_attr(group_title)}"{logo_attr},{canonical}'
            )
            lines.append("#KODIPROP:inputstream=inputstream.adaptive")
            lines.append(f"#KODIPROP:inputstream.adaptive.manifest_type={manifest_type}")
            lines.append("#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd")
            if ck_prop:
                lines.append(ck_prop)
            lines.append(f"#KODIPROP:inputstream.adaptive.stream_headers={entry_headers}")
            lines.append(f"#KODIPROP:inputstream.adaptive.manifest_headers={entry_headers}")
            lines.append(target_url)

        if magma_channels:
            m_headers = magma_stream_headers or ""
            for slug, meta in sorted(magma_channels.items(), key=_sort_key):
                if slug in mappings or meta.get("enabled") is False:
                    continue
                canonical = meta.get("canonical_name") or slug.replace("-", " ").title()
                group_title = meta.get("group_title") or "[17] MAGMA"
                has_logo = _has_channel_logo(slug, meta)
                logo_attr = (
                    f' tvg-logo="{_escape_attr(base_url)}/logo/{_escape_attr(slug)}"'
                    if has_logo
                    else ""
                )
                lines.append(
                    f'#EXTINF:-1 tvg-id="{_escape_attr(slug)}" tvg-name="{_escape_attr(canonical)}"'
                    f' group-title="{_escape_attr(group_title)}"{logo_attr},{canonical}'
                )
                magma_url = (
                    f"{base_url}/kodi/magma/{slug}.m3u8|{m_headers}"
                    if m_headers
                    else f"{base_url}/kodi/magma/{slug}.m3u8"
                )
                lines.append(magma_url)

        if disney_bindings:
            lines.extend(
                FlowProxyHandler._disney_m3u_lines(
                    base_url,
                    disney_bindings,
                    disney_max_resolution,
                    local_logos_only,
                    cached_logo_files,
                    mappings=mappings,
                )
            )

        if dgo_channels:
            lines.extend(
                FlowProxyHandler._dgo_m3u_lines(
                    base_url,
                    dgo_channels,
                    dgo_widevine_fallback,
                    dgo_clearkey_check,
                    local_logos_only,
                    cached_logo_files,
                    mappings=mappings,
                )
            )

        if custom_m3u_lines:
            lines.extend(str(line) for line in custom_m3u_lines if line)

        body = "\n".join(lines).encode("utf-8")
        etag = f'"{hashlib.sha256(body).hexdigest()[:16]}"'
        return body, etag

    def _serve_prewarm_playlist(self, is_head: bool = False) -> bool:
        """Sirve el snapshot local sin instanciar resolvers durante el arranque."""
        try:
            snap = load_playlist_snapshot(
                str(_get_cached_profile_dir()),
                expected_port=self.server.server_port,
                expected_version=APP_VERSION,
            )
        except (OSError, TypeError, ValueError):
            snap = None
        if snap is None:
            return False
        if _is_not_modified(getattr(self, "headers", None), snap.etag):
            self.close_connection = True
            self.send_response(304)
            self.send_header("ETag", snap.etag)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self._note_playlist_request()
            return True
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.apple.mpegurl; charset=utf-8")
        self.send_header("ETag", snap.etag)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(snap.payload)))
        self.end_headers()
        if not is_head:
            if self._write_body(snap.payload):
                self._note_playlist_request()
        return True

    @staticmethod
    def _cached_epg_gzip(
        ext_path: Optional[Path], data: Optional[bytes], etag: str, mtime: float,
        source_is_gz: bool,
    ) -> Optional[bytes]:
        """Comprime el EPG una vez por versión y lo reutiliza entre peticiones."""
        global _epg_gzip_cache
        key = (str(etag), int(mtime))
        with _epg_gzip_cache_lock:
            if _epg_gzip_cache is not None and _epg_gzip_cache[:2] == key:
                return _epg_gzip_cache[2]
        try:
            if ext_path is not None:
                raw = ext_path.read_bytes()
            else:
                raw = bytes(data or b"")
            payload = raw if source_is_gz or raw[:2] == b"\x1f\x8b" else gzip.compress(raw, 6)
        except (OSError, EOFError, zlib.error):
            return None
        with _epg_gzip_cache_lock:
            _epg_gzip_cache = (key[0], key[1], payload)
        return payload

    def _serve_prewarm_epg(self, path: str, is_head: bool = False) -> bool:
        """Sirve EPG gzip persistido (o su forma XML) antes del warmup."""
        compressed = path.endswith(".gz")
        try:
            snap = load_epg_snapshot(str(_get_cached_profile_dir()))
            if snap is None:
                return False
            payload = snap.payload if compressed else gzip.decompress(snap.payload)
        except (OSError, TypeError, ValueError, EOFError, zlib.error):
            return False
        etag = snap.etag if compressed else f'"{hashlib.sha256(payload).hexdigest()[:32]}"'
        if _is_not_modified(getattr(self, "headers", None), etag):
            self.close_connection = True
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip" if compressed else "application/xml; charset=utf-8")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "public, max-age=3600")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if not is_head:
            self._write_body(payload)
        return True

    def _serve_m3u(self, resolver=None, is_head: bool = False) -> None:
        if resolver is None:
            resolver = self.resolver or self.get_resolver()
        host_hdr = self.headers.get("Host") or f"127.0.0.1:{self.server.server_port}"
        base_url = f"http://{host_hdr}"

        vault = get_default_vault()
        mappings = getattr(resolver, "_slug_mappings", {})
        mappings_ver = getattr(resolver, "_mappings_version", None)
        mappings_len = len(mappings)
        vault_ver = getattr(vault, "_version", None)
        epg_ids = _get_epg_ids()
        local_logos_only = bool(getattr(resolver, "local_logos_only", False))
        cached_logo_files: Optional[set] = None
        cached_logo_count = -1
        if local_logos_only:
            logos_dir = _get_cached_profile_dir() / "logos"
            try:
                cached_logo_files = {entry.name for entry in os.scandir(logos_dir) if entry.is_file()}
            except OSError:
                cached_logo_files = set()
            cached_logo_count = len(cached_logo_files)

        from .utils import get_addon_setting

        magma_on = get_addon_setting("magma_enabled", "true").strip().lower() not in ("false", "0", "no")
        if magma_on:
            magma = self.magma_resolver if self.magma_resolver is not None else self.get_magma_resolver()
            if getattr(magma, "enabled", True):
                magma_channels = magma.get_channels()
                magma_ver = getattr(magma, "_channels_version", None)
                magma_len = len(magma_channels)
                magma_headers = magma.get_stream_headers()
            else:
                magma_channels = {}
                magma_ver = 0
                magma_len = 0
                magma_headers = ""
        else:
            magma_channels = {}
            magma_ver = 0
            magma_len = 0
            magma_headers = ""

        # Disney+: lectura de disco local (stale-while-revalidate), sin red en la ruta caliente.
        disney_bindings: Dict[str, Dict[str, Any]] = {}
        disney_res = "auto"
        dv = ""
        disney = self._disney_or_none()
        if disney is not None:
            try:
                disney_bindings = dict(disney.get_bindings(allow_stale=True) or {})
                disney_res = str(getattr(disney, "max_resolution", "auto") or "auto")
                dv = f"{getattr(disney, 'bindings_version', '')}:{disney_res}"
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Disney+ omitido en M3U: {type(exc).__name__}")
                disney_bindings = {}
                dv = ""
        dl = len(disney_bindings)

        # DGO Backup (opt-in estricto): sin imports ni trabajo cuando está deshabilitado.
        dgo_channels: Dict[str, Dict[str, Any]] = {}
        dgo_ver = ""
        dgo_wv = False
        dgo_inst = self.get_dgo_resolver()
        if dgo_inst is not None:
            try:
                dgo_channels = dict(dgo_inst.get_channels() or {})
                dgo_ver = str(dgo_inst.get_state_version() or "")
                dgo_wv = _dgo_widevine_fallback_enabled()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"DGO omitido en M3U: {type(exc).__name__}")
                dgo_channels = {}
                dgo_ver = ""
        dgo_len = len(dgo_channels)

        # Listas M3U externas opt-in (2 slots): sólo líneas ya cacheadas en disco;
        # el refresco remoto se dispara en background y nunca bloquea esta ruta.
        custom_m3u_lines: List[str] = []
        custom_m3u_count = 0
        custom_m3u_sig = ""
        try:
            # get_m3u_info()/get_m3u_lines() ya dispara refresh_async una sola vez.
            custom_mgr = get_custom_m3u_manager()
            info_fn = getattr(custom_mgr, "get_m3u_info", None)
            if callable(info_fn):
                raw_custom_lines, info_count, info_sha = info_fn(
                    local_logos_only=local_logos_only
                )
                custom_m3u_lines = [
                    str(line) for line in (raw_custom_lines or []) if line
                ]
                custom_m3u_count = int(info_count or 0)
                custom_m3u_sig = str(info_sha or "")[:16] if custom_m3u_lines else ""
            else:
                custom_m3u_lines = [
                    str(line)
                    for line in (
                        custom_mgr.get_m3u_lines(local_logos_only=local_logos_only)
                        or []
                    )
                    if line
                ]
                custom_m3u_count = sum(
                    1 for line in custom_m3u_lines if line.upper().startswith("#EXTINF")
                )
                if custom_m3u_lines:
                    custom_m3u_sig = hashlib.sha256(
                        "\n".join(custom_m3u_lines).encode("utf-8")
                    ).hexdigest()[:16]
        except Exception as exc:  # noqa: BLE001
            log_warn(f"custom_m3u omitido en M3U: {type(exc).__name__}")
            custom_m3u_lines = []
            custom_m3u_count = 0
            custom_m3u_sig = ""

        cache_key = (
            f"{base_url}|ll={int(local_logos_only)}|lc={cached_logo_count}"
            f"|mv={magma_ver}|ml={magma_len}|dv={dv}|dl={dl}"
            f"|dgov={dgo_ver}|dgol={dgo_len}|dgowv={int(dgo_wv)}"
            f"|cmc={custom_m3u_count}|cms={custom_m3u_sig}"
        )
        body: Optional[bytes] = None
        etag = ""
        with _m3u_cache_lock:
            cached = _m3u_cache.get(cache_key)
            if cached is not None:
                (
                    c_body,
                    c_etag,
                    c_mappings,
                    c_mappings_ver,
                    c_mappings_len,
                    c_vault,
                    c_vault_ver,
                    c_epg_ids,
                ) = cached
                if (
                    c_mappings is mappings
                    and c_mappings_ver == mappings_ver
                    and c_mappings_len == mappings_len
                    and c_vault is vault
                    and c_vault_ver == vault_ver
                    and c_epg_ids is epg_ids
                ):
                    _m3u_cache.move_to_end(cache_key)
                    body = c_body
                    etag = c_etag
                    snapshot_path = _get_cached_profile_dir() / "playlist.m3u"
                    if not snapshot_path.exists():
                        _repair_playlist_snapshot_async(
                            body,
                            int(self.server.server_port),
                            mappings_len + magma_len + dl + dgo_len + custom_m3u_count,
                        )

        if body is None:
            build_kwargs: Dict[str, Any] = {}
            if local_logos_only:
                build_kwargs["local_logos_only"] = True
                build_kwargs["cached_logo_files"] = cached_logo_files
            if magma_channels:
                build_kwargs["magma_channels"] = magma_channels
                build_kwargs["magma_stream_headers"] = magma_headers
            if disney_bindings:
                build_kwargs["disney_bindings"] = disney_bindings
                build_kwargs["disney_max_resolution"] = disney_res
            if dgo_channels:
                build_kwargs["dgo_channels"] = dgo_channels
                build_kwargs["dgo_widevine_fallback"] = dgo_wv
                mk_ck = getattr(dgo_inst, "make_clearkey_checker", None)
                build_kwargs["dgo_clearkey_check"] = (
                    mk_ck() if callable(mk_ck) else getattr(dgo_inst, "has_clearkey_for_slug", None)
                )
            if custom_m3u_lines:
                build_kwargs["custom_m3u_lines"] = custom_m3u_lines
            body, etag = self._build_m3u_payload(base_url, mappings, vault, epg_ids, **build_kwargs)
            try:
                saved = save_playlist_snapshot(
                    str(_get_cached_profile_dir()),
                    body,
                    int(self.server.server_port),
                    channel_count=mappings_len + magma_len + dl + dgo_len + custom_m3u_count,
                    fsync=False,
                    app_version=APP_VERSION,
                )
                if not saved:
                    logger.warning("No se pudo guardar el snapshot de playlist")
            except (OSError, TypeError, ValueError) as exc:
                logger.warning("Error guardando snapshot de playlist: %s", exc)
            with _m3u_cache_lock:
                _m3u_cache[cache_key] = (
                    body,
                    etag,
                    mappings,
                    mappings_ver,
                    mappings_len,
                    vault,
                    vault_ver,
                    epg_ids,
                )
                _m3u_cache.move_to_end(cache_key)
                max_entries = _m3u_cache_max_entries()
                while len(_m3u_cache) > max_entries:
                    _m3u_cache.popitem(last=False)

        m3u_cache_control = "no-cache" if (disney_bindings or dgo_channels) else "public, max-age=3600"

        if _is_not_modified(getattr(self, "headers", None), etag):
            self.close_connection = True
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", m3u_cache_control)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()
            self._note_playlist_request()
            return

        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.apple.mpegurl; charset=utf-8")
        self.send_header("ETag", etag)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", m3u_cache_control)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not is_head:
            if self._write_body(body):
                self._note_playlist_request()

    def _send_epg_headers(
        self,
        compressed: bool,
        etag: str,
        mtime: float,
        content_length: Optional[int],
        cacheable: Optional[bool] = None,
    ) -> None:
        """Envía cabeceras HTTP para respuestas EPG.

        ``cacheable=False`` se usa para el XMLTV sintético mínimo servido antes
        de que termine la primera descarga real del EPG: nunca debe quedar
        cacheado por Kodi/PVR porque el archivo definitivo llegará después.
        Si no se indica, una longitud desconocida se considera sintética.
        """
        if cacheable is None:
            cacheable = content_length is not None
        ct = "application/gzip" if compressed else "application/xml; charset=utf-8"
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", ct)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Last-Modified", email.utils.formatdate(mtime, usegmt=True))
        self.send_header(
            "Cache-Control",
            "public, max-age=3600" if cacheable else "no-store, no-cache, must-revalidate",
        )
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        if content_length is not None:
            self.send_header("Content-Length", str(content_length))
        self.end_headers()

    def _disney_epg_fragment(self) -> Tuple[Optional[bytes], str]:
        """(fragmento XMLTV Disney, tag de ETag) o (None, "") si no hay nada que inyectar."""
        disney = self._disney_or_none()
        if disney is None:
            return None, ""
        try:
            bindings = disney.get_bindings(allow_stale=True) or {}
            if not bindings:
                return None, ""
            from .disney.epg import compute_disney_epg_sig, render_combined_disney_xmltv_fragment

            fragment = render_combined_disney_xmltv_fragment(bindings)
            if not fragment:
                return None, ""
            tag = compute_disney_epg_sig(bindings)
            return fragment, f"d{tag}"
        except Exception as exc:  # noqa: BLE001
            log_warn(f"EPG Disney omitido: {type(exc).__name__}")
            return None, ""

    @staticmethod
    def _iter_epg_plain_chunks(
        ext_path: Optional[Path], data: Optional[bytes], source_is_gz: bool
    ) -> Iterator[bytes]:
        """Itera el XMLTV base ya descomprimido, en chunks de 64 KB."""
        if ext_path is not None:
            opener = gzip.open if source_is_gz else open
            with opener(ext_path, "rb") as fh:  # type: ignore[operator]
                while True:
                    chunk = fh.read(EPG_STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk
            return
        payload = data or b""
        if payload[:2] == b"\x1f\x8b":
            payload = gzip.decompress(payload)
        for i in range(0, len(payload), EPG_STREAM_CHUNK_SIZE):
            yield payload[i:i + EPG_STREAM_CHUNK_SIZE]

    def _serve_epg_spliced(
        self,
        compressed: bool,
        ext_path: Optional[Path],
        data: Optional[bytes],
        etag: str,
        mtime: float,
        source_is_gz: bool,
        fragment: Any,
        is_head: bool,
    ) -> bool:
        """Sirve el EPG con el fragmento Disney inyectado (streaming). False => usar fast-path."""
        try:
            from .disney.epg import iter_spliced_xmltv_chunks

            if is_head:
                self._send_epg_headers(
                    compressed, etag, mtime, None, cacheable=ext_path is not None
                )
                return True
            source = self._iter_epg_plain_chunks(ext_path, data, source_is_gz)
            spliced = iter_spliced_xmltv_chunks(source, fragment)
            first = next(spliced, b"")  # valida antes de enviar cabeceras
        except Exception as exc:  # noqa: BLE001
            log_warn(f"EPG Disney no inyectado: {type(exc).__name__}")
            return False

        self._send_epg_headers(
            compressed, etag, mtime, None, cacheable=ext_path is not None
        )
        comp = zlib.compressobj(4, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5) if compressed else None
        try:
            pending = first
            while True:
                if pending:
                    out = comp.compress(pending) if comp is not None else pending
                    if out and not self._write_body(out):
                        return True
                pending = next(spliced, None)
                if pending is None:
                    break
            if comp is not None:
                tail = comp.flush()
                if tail:
                    self._write_body(tail)
        except (OSError, zlib.error, EOFError) as exc:
            log_warn(f"Error en streaming EPG Disney: {exc}")
            self.close_connection = True
        finally:
            close_fn = getattr(spliced, "close", None)
            if callable(close_fn):
                close_fn()
        return True

    def _serve_epg(self, path: str, is_head: bool = False) -> None:
        """Sirve el EPG en streaming de chunks de 64 KB sin doble buffer en RAM."""
        compressed = path.endswith(".gz")
        provider = get_epg_provider()
        try:
            ext_path, data, etag, mtime, source_is_gz = provider.get_epg_stream(
                compressed=compressed,
                stop_event=getattr(self.server, "stop_event", None),
                background_sanitize=True,
            )
        except TypeError:
            try:
                ext_path, data, etag, mtime, source_is_gz = provider.get_epg_stream(
                    compressed=compressed,
                    stop_event=getattr(self.server, "stop_event", None),
                )
            except TypeError:
                # Compatibilidad con providers/mocks de terceros anteriores a stop_event.
                ext_path, data, etag, mtime, source_is_gz = provider.get_epg_stream(
                    compressed=compressed
                )

        # Disney+: sólo si hay fragmentos; si no, el fast-path queda idéntico a v1.5.9.
        disney_fragment, disney_tag = self._disney_epg_fragment()
        if disney_fragment is not None:
            etag = _suffix_etag(etag, disney_tag)

        cacheable = ext_path is not None
        epg_cache_control = (
            "public, max-age=3600" if cacheable else "no-store, no-cache, must-revalidate"
        )

        if cacheable and _is_not_modified(getattr(self, "headers", None), etag, mtime=mtime):
            self.close_connection = True
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Last-Modified", email.utils.formatdate(mtime, usegmt=True))
            self.send_header("Cache-Control", epg_cache_control)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        # Fast-path gzip sólo para payload sintético pequeño en RAM (ext_path is None);
        # cuando existe archivo en disco se streamea en chunks de 64 KB sin cargar 6.8 MB a RAM.
        if compressed and disney_fragment is None and ext_path is None:
            cached_gzip = self._cached_epg_gzip(ext_path, data, etag, mtime, source_is_gz)
            if cached_gzip is not None:
                self._send_epg_headers(True, etag, mtime, len(cached_gzip), cacheable=cacheable)
                if not is_head:
                    self._write_body(cached_gzip)
                return

        if disney_fragment is not None:
            if self._serve_epg_spliced(
                compressed, ext_path, data, etag, mtime, source_is_gz, disney_fragment, is_head
            ):
                return

        if ext_path is not None:
            try:
                if compressed == source_is_gz:
                    file_size = ext_path.stat().st_size
                    if is_head:
                        self._send_epg_headers(compressed, etag, mtime, file_size, cacheable=cacheable)
                        return
                    with open(ext_path, "rb") as fh:
                        self._send_epg_headers(compressed, etag, mtime, file_size, cacheable=cacheable)
                        while True:
                            chunk = fh.read(EPG_STREAM_CHUNK_SIZE)
                            if not chunk:
                                break
                            if not self._write_body(chunk):
                                break
                    return

                if not compressed and source_is_gz:
                    if is_head:
                        if not ext_path.is_file():
                            raise FileNotFoundError(ext_path)
                        self._send_epg_headers(compressed, etag, mtime, None, cacheable=cacheable)
                        return
                    with gzip.open(ext_path, "rb") as gz_fh:
                        self._send_epg_headers(compressed, etag, mtime, None, cacheable=cacheable)
                        while True:
                            chunk = gz_fh.read(EPG_STREAM_CHUNK_SIZE)
                            if not chunk:
                                break
                            if not self._write_body(chunk):
                                break
                    return

                # compressed=True sobre archivo .xml en disco: comprimir en streaming
                if is_head:
                    if not ext_path.is_file():
                        raise FileNotFoundError(ext_path)
                    self._send_epg_headers(compressed, etag, mtime, None, cacheable=cacheable)
                    return
                with open(ext_path, "rb") as raw_fh:
                    self._send_epg_headers(compressed, etag, mtime, None, cacheable=cacheable)
                    comp = zlib.compressobj(4, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5)
                    while True:
                        chunk = raw_fh.read(EPG_STREAM_CHUNK_SIZE)
                        if not chunk:
                            break
                        out = comp.compress(chunk)
                        if out and not self._write_body(out):
                            return
                    tail = comp.flush()
                    if tail:
                        self._write_body(tail)
                return
            except (OSError, zlib.error, EOFError) as exc:
                log_warn(f"Error en streaming EPG desde {ext_path}: {exc}")
                self.send_error(503, "Error sirviendo EPG")
                return

        payload = data or b""
        self._send_epg_headers(compressed, etag, mtime, len(payload), cacheable=cacheable)
        if not is_head and payload:
            self._write_body(payload)


def close_http_pools() -> None:
    """Cierra los pools HTTP instanciados sin crear ninguno nuevo."""
    global _logo_http_pool
    with _logo_pool_lock:
        logo_pool, _logo_http_pool = _logo_http_pool, None
    if logo_pool is not None:
        try:
            logo_pool.close()
        except Exception:
            pass
    for attr in ("resolver", "magma_resolver", "dgo_resolver"):
        inst = getattr(FlowProxyHandler, attr, None)
        pool = getattr(inst, "_http_pool", None) if inst is not None else None
        if pool is not None:
            try:
                pool.close()
            except Exception:
                pass
        seg_pool = getattr(inst, "_segment_pool", None) if inst is not None else None
        if seg_pool is not None and seg_pool is not pool and getattr(inst, "_owns_segment_pool", False):
            try:
                seg_pool.close()
            except Exception:
                pass
    _clear_epg_gzip_cache()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Servidor HTTP con cola de accept ampliada y pool acotado de hilos."""

    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"
    block_on_close = False
    request_queue_size = 32
    max_workers = 8

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        bind_and_activate: bool = True,
        max_workers: Optional[int] = None,
    ):
        self._closing = False
        self.stop_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_sockets: set = set()
        self._active_upstream_sockets: set = set()
        self.playlist_request_count: int = 0
        if max_workers is not None:
            self.max_workers = max(1, int(max_workers))
        elif type(self).max_workers != ThreadedHTTPServer.max_workers:
            self.max_workers = max(1, int(type(self).max_workers))
        else:
            try:
                from .device_profile import get_device_profile
                self.max_workers = max(1, int(get_device_profile().http_server_workers))
            except (ImportError, TypeError, ValueError, AttributeError):
                self.max_workers = type(self).max_workers
        self._worker_slots = threading.BoundedSemaphore(self.max_workers)
        self._magma_seg_slots = threading.BoundedSemaphore(max(2, min(4, self.max_workers - 3)))
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    @staticmethod
    def _close_request_socket(request) -> None:
        try:
            request.close()
        except OSError:
            pass

    @staticmethod
    def _send_busy_response(request) -> None:
        """Responde 503 sin bloquear el hilo accept()."""
        body = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Length: 0\r\n"
            b"Retry-After: 1\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        try:
            settimeout = getattr(request, "settimeout", None)
            if callable(settimeout):
                settimeout(0.2)
            request.sendall(body)
        except (OSError, AttributeError):
            pass

    def process_request(self, request, client_address) -> None:
        """Atiende la conexión con espera breve (0.15 s) y 503 no bloqueante si sigue lleno.

        Si el pool está saturado tras el timeout se devuelve un 503 mínimo con
        ``Retry-After`` y se cierra el socket inmediatamente. Cualquier fallo al
        arrancar el hilo libera el slot y cierra el socket (cero fugas de semáforo).
        """
        if self._closing or self.stop_event.is_set():
            self._close_request_socket(request)
            return
        if not self._worker_slots.acquire(timeout=0.15):
            self._send_busy_response(request)
            self._close_request_socket(request)
            return
        thread = threading.Thread(
            target=self._process_request_thread_limited,
            args=(request, client_address),
            name="flowproxy-http-worker",
            daemon=True,
        )
        try:
            thread.start()
        except Exception:
            self._worker_slots.release()
            self._close_request_socket(request)

    def _process_request_thread_limited(self, request, client_address) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()

    def process_request_thread(self, request, client_address) -> None:
        with self._active_lock:
            self._active_sockets.add(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._active_lock:
                self._active_sockets.discard(request)

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if self._closing or isinstance(exc, CLIENT_DISCONNECT_ERRORS):
            return
        super().handle_error(request, client_address)

    def register_upstream_socket(self, sock: Any) -> None:
        """Registra un socket upstream activo para interrumpirlo en shutdown."""
        if sock is None:
            return
        with self._active_lock:
            self._active_upstream_sockets.add(sock)

    def unregister_upstream_socket(self, sock: Any) -> None:
        """Elimina un socket upstream del registro activo."""
        if sock is None:
            return
        with self._active_lock:
            self._active_upstream_sockets.discard(sock)

    def close_active_sockets(self) -> None:
        """Interrumpe y cierra todos los sockets de clientes y upstreams activos."""
        with self._active_lock:
            sockets = list(self._active_sockets) + list(self._active_upstream_sockets)
            self._active_sockets.clear()
            self._active_upstream_sockets.clear()
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def server_close(self) -> None:
        self._closing = True
        self.stop_event.set()
        self.close_active_sockets()
        super().server_close()
    def shutdown(self) -> None:
        self.stop_event.set()
        super().shutdown()

    def serve_forever(self, poll_interval: float = 0.05) -> None:
        super().serve_forever(poll_interval=poll_interval)


def create_flow_server(preferred_port: int = 18080) -> Tuple[ThreadedHTTPServer, int]:
    """Bind localhost using the contracted candidate order and forbidden-port guard."""
    candidates = [int(preferred_port)] + list(range(18110, 18131)) + [0] * 5
    for candidate in candidates:
        if candidate and candidate in FORBIDDEN_PORTS:
            continue
        server = ThreadedHTTPServer(("127.0.0.1", candidate), FlowProxyHandler, bind_and_activate=False)
        try:
            server.server_bind()
            actual = int(server.server_address[1])
            if actual in FORBIDDEN_PORTS:
                server.server_close()
                continue
            server.server_activate()
            return server, actual
        except OSError:
            server.server_close()
    raise OSError("No se pudo enlazar un puerto local permitido")
