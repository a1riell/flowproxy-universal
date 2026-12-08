"""
Módulo de utilidades para IPTV Flow Proxy.
Solo helpers utilizados por la lógica Flow.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import http.client
import json
import logging
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse
import urllib.request

from . import fs_utils

try:
    import xbmc
    import xbmcaddon
    import xbmcgui
    import xbmcvfs
    IN_KODI = True
except ImportError:
    IN_KODI = False

logger = logging.getLogger("flowproxy_utils")


def is_in_kodi() -> bool:
    """Indica si el código se está ejecutando dentro del runtime de Kodi."""
    return IN_KODI


def log_info(message: str) -> None:
    """Emite log informativo tanto en Kodi como en terminal standalone."""
    msg = f"[IPTV FlowProxy] {message}"
    if IN_KODI:
        xbmc.log(msg, level=xbmc.LOGINFO)
    else:
        logger.info(msg)


def log_warn(message: str) -> None:
    """Emite advertencia tanto en Kodi como en terminal standalone."""
    msg = f"[IPTV FlowProxy] {message}"
    if IN_KODI:
        xbmc.log(msg, level=xbmc.LOGWARNING)
    else:
        logger.warning(msg)


def log_error(message: str) -> None:
    """Emite error tanto en Kodi como en terminal standalone."""
    msg = f"[IPTV FlowProxy] {message}"
    if IN_KODI:
        xbmc.log(msg, level=xbmc.LOGERROR)
    else:
        logger.error(msg)


def get_addon_setting(key: str, default: str = "") -> str:
    try:
        if IN_KODI:
            value = xbmcaddon.Addon("service.iptv.flowproxy").getSetting(str(key))
            return str(value) if value not in (None, "") else default
    except Exception:
        pass
    return default


def set_addon_setting(key: str, value: str) -> bool:
    try:
        if IN_KODI:
            return bool(xbmcaddon.Addon("service.iptv.flowproxy").setSetting(str(key), str(value)))
    except Exception:
        pass
    return False


def parse_version_tuple(v_str: str) -> Tuple[int, ...]:
    """Convierte cadena de versión a tupla de enteros para comparación semántica."""
    nums = [int(n) for n in re.findall(r"\d+", v_str or "")]
    return tuple(nums) if nums else (0,)


_INSECURE_SSL_CTX: Optional[ssl.SSLContext] = None
_VERIFIED_SSL_CTX: Optional[ssl.SSLContext] = None
_SSL_CTX_LOCK = threading.Lock()
_ISO_FRAC_RE = re.compile(r"(\.\d+)(?=(?:[+-]\d{2}:?\d{2}|[Zz])?$)")
_ISO_TZ_NOCOLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def normalize_iso_timestamp(raw: str) -> str:
    """Normaliza timestamps ISO-8601 (Z y fracciones != 3/6 dígitos) para Python 3.8-3.10."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    else:
        s = _ISO_TZ_NOCOLON_RE.sub(r"\1:\2", s)

    def _pad_frac(match: re.Match) -> str:
        digits = match.group(1)[1:]
        return "." + digits[:6].ljust(6, "0")

    return _ISO_FRAC_RE.sub(_pad_frac, s, count=1)


def create_insecure_ssl_context() -> ssl.SSLContext:
    """Devuelve singleton inmutable de contexto SSL sin verificación estricta."""
    global _INSECURE_SSL_CTX
    if _INSECURE_SSL_CTX is None:
        with _SSL_CTX_LOCK:
            if _INSECURE_SSL_CTX is None:
                try:
                    ctx = ssl._create_unverified_context()
                except Exception:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                _INSECURE_SSL_CTX = ctx
    return _INSECURE_SSL_CTX


@dataclass
class HttpResponse:
    """Respuesta HTTP ligera devuelta por HttpKeepAlivePool."""

    status: int
    headers: Any
    body: bytes = b""
    reason: str = ""
    final_url: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.headers, dict):
            msg = http.client.HTTPMessage()
            for key, value in self.headers.items():
                msg[str(key)] = str(value)
            self.headers = msg


class HttpKeepAlivePool:
    """Pool thread-safe de conexiones HTTP/HTTPS keep-alive sobre stdlib."""

    _REDIRECT_STATUSES = (301, 302, 303, 307, 308)
    _RETRYABLE_ERRORS = (http.client.HTTPException, OSError, TimeoutError)

    def __init__(
        self,
        ssl_context: Optional[ssl.SSLContext] = None,
        max_hosts: int = 10,
        max_per_host: int = 4,
        idle_ttl: float = 45.0,
        default_max_redirects: int = 5,
    ) -> None:
        self.ssl_context = ssl_context if ssl_context is not None else create_insecure_ssl_context()
        self.max_hosts = max(1, int(max_hosts))
        self.max_per_host = max(1, int(max_per_host))
        self.idle_ttl = max(0.0, float(idle_ttl))
        self.default_max_redirects = max(0, int(default_max_redirects))
        self._pool: OrderedDict[Tuple[str, str, int], List[Tuple[http.client.HTTPConnection, float]]] = (
            OrderedDict()
        )
        self._lock = threading.Lock()

    @staticmethod
    def _close_quietly(conn: Optional[http.client.HTTPConnection]) -> None:
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass

    def _acquire(
        self, key: Tuple[str, str, int], timeout: float
    ) -> Tuple[http.client.HTTPConnection, bool]:
        now = time.monotonic()
        stale: List[http.client.HTTPConnection] = []
        chosen: Optional[http.client.HTTPConnection] = None

        with self._lock:
            bucket = self._pool.get(key)
            if bucket:
                self._pool.move_to_end(key)
                while bucket:
                    conn, last_used = bucket.pop()
                    if self.idle_ttl > 0 and (now - last_used) > self.idle_ttl:
                        stale.append(conn)
                        continue
                    chosen = conn
                    break
                if not bucket:
                    self._pool.pop(key, None)

        for conn in stale:
            self._close_quietly(conn)

        if chosen is not None:
            chosen.timeout = timeout
            sock = getattr(chosen, "sock", None)
            if sock is not None:
                try:
                    sock.settimeout(timeout)
                except OSError:
                    pass
            return chosen, True

        scheme, host, port = key
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=self.ssl_context)
        elif scheme == "http":
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        else:
            raise ValueError(f"Esquema HTTP no soportado: {scheme}")
        return conn, False

    def _release(self, key: Tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        to_close: List[http.client.HTTPConnection] = []
        now = time.monotonic()

        with self._lock:
            # Purgar conexiones idle/CLOSE_WAIT vencidas de TODOS los hosts.
            empty_keys: List[Tuple[str, str, int]] = []
            for host_key, host_bucket in self._pool.items():
                fresh: List[Tuple[http.client.HTTPConnection, float]] = []
                for item_conn, last_used in host_bucket:
                    expired = self.idle_ttl > 0 and (now - last_used) > self.idle_ttl
                    closed_sock = getattr(item_conn, "sock", True) is None
                    if expired or closed_sock:
                        to_close.append(item_conn)
                    else:
                        fresh.append((item_conn, last_used))
                if fresh:
                    self._pool[host_key] = fresh
                else:
                    empty_keys.append(host_key)
            for host_key in empty_keys:
                self._pool.pop(host_key, None)

            bucket = self._pool.get(key)
            if bucket is None:
                while len(self._pool) >= self.max_hosts:
                    _, evicted = self._pool.popitem(last=False)
                    for item_conn, _ in evicted:
                        to_close.append(item_conn)
                self._pool[key] = [(conn, now)]
            else:
                self._pool.move_to_end(key)
                while len(bucket) >= self.max_per_host:
                    old_conn, _ = bucket.pop(0)
                    to_close.append(old_conn)
                bucket.append((conn, now))

        for item_conn in to_close:
            self._close_quietly(item_conn)

    @staticmethod
    def _ensure_nodelay(conn: http.client.HTTPConnection) -> None:
        if getattr(conn, "sock", None) is None:
            conn.connect()
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def _send_once(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]],
        timeout: float,
        max_bytes: Optional[int],
        drain_body: bool,
        body: Optional[bytes] = None,
        retry_reused: bool = True,
    ) -> HttpResponse:
        if max_bytes is not None and max_bytes < 0:
            max_bytes = None
        parts = urllib.parse.urlsplit(url)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"URL HTTP inválida: {url}")

        host = parts.hostname
        port = parts.port or (443 if scheme == "https" else 80)
        req_path = parts.path or "/"
        if parts.query:
            req_path = f"{req_path}?{parts.query}"

        key = (scheme, host, port)
        req_headers = dict(headers) if headers else {}
        if not any(k.lower() == "connection" for k in req_headers):
            req_headers["Connection"] = "keep-alive"

        method_upper = method.upper()
        max_attempts = 2
        for attempt in range(max_attempts):
            conn, reused = self._acquire(key, timeout)
            can_reuse = False
            try:
                if not reused:
                    self._ensure_nodelay(conn)
                conn.request(method_upper, req_path, body=body, headers=req_headers)
                resp = conn.getresponse()
                try:
                    if method_upper == "HEAD":
                        resp_body = b""
                        resp.read()
                        can_reuse = True
                    elif max_bytes is not None:
                        resp_body = resp.read(max_bytes)
                        can_reuse = bool(getattr(resp, "isclosed", lambda: False)())
                    elif drain_body:
                        resp_body = resp.read()
                        can_reuse = True
                    else:
                        resp_body = b""
                        can_reuse = False

                    conn_hdr = (resp.getheader("Connection") or "").lower()
                    if resp.will_close or "close" in conn_hdr:
                        can_reuse = False

                    return HttpResponse(
                        status=int(resp.status),
                        headers=resp.headers,
                        body=resp_body,
                        reason=getattr(resp, "reason", "") or "",
                    )
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
            except self._RETRYABLE_ERRORS:
                can_reuse = False
                self._close_quietly(conn)
                if reused and attempt == 0 and retry_reused:
                    continue
                raise
            finally:
                if can_reuse:
                    self._release(key, conn)
                else:
                    self._close_quietly(conn)

        raise RuntimeError(f"Fallo inesperado ejecutando {method_upper} {host}")

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
        max_bytes: Optional[int] = None,
        follow_redirects: bool = False,
        max_redirects: Optional[int] = None,
        body: Optional[bytes] = None,
        retry_reused: bool = True,
    ) -> HttpResponse:
        """Ejecuta una petición HTTP reutilizando sockets keep-alive cuando es seguro.

        ``retry_reused=False`` desactiva el reintento transparente sobre un socket
        reutilizado (necesario para POST no idempotentes como refreshToken).
        """
        current_method = method.upper()
        current_url = url
        current_body = body
        if max_bytes is not None and max_bytes < 0:
            max_bytes = None
        effective_max_redirects = (
            self.default_max_redirects if max_redirects is None else int(max_redirects)
        )
        hops = max(0, effective_max_redirects) if follow_redirects else 0

        for _ in range(hops + 1):
            resp = self._send_once(
                current_method,
                current_url,
                headers=headers,
                timeout=timeout,
                max_bytes=max_bytes,
                drain_body=True,
                body=current_body,
                retry_reused=retry_reused,
            )
            if not follow_redirects or resp.status not in self._REDIRECT_STATUSES:
                resp.final_url = current_url
                return resp
            location = resp.headers.get("Location") if resp.headers else None
            if not location:
                resp.final_url = current_url
                return resp
            current_url = urllib.parse.urljoin(current_url, location)
            if resp.status == 303 or (resp.status in (301, 302) and current_method not in ("GET", "HEAD")):
                current_method = "GET"
                current_body = None

        resp.final_url = current_url
        return resp

    def close(self) -> None:
        """Cierra todas las conexiones activas del pool."""
        with self._lock:
            conns = [conn for bucket in self._pool.values() for conn, _ in bucket]
            self._pool.clear()
        for conn in conns:
            self._close_quietly(conn)


def get_addon_profile_dir(addon_id: str = "service.iptv.flowproxy") -> Path:
    """Devuelve el directorio de datos de usuario (profile) del add-on."""
    if IN_KODI:
        try:
            translate_fn = getattr(xbmcvfs, "translatePath", None)
            if not translate_fn:
                translate_fn = getattr(xbmc, "translatePath", None)
            if translate_fn:
                addon = xbmcaddon.Addon(addon_id)
                profile_str = translate_fn(addon.getAddonInfo("profile"))
                if profile_str:
                    p = Path(profile_str)
                    p.mkdir(parents=True, exist_ok=True)
                    return p
        except Exception:
            pass
    # Fallback para entorno standalone / pruebas
    return fs_utils.get_addon_profile_dir(addon_id)


def atomic_replace_file(source: Path, target: Path) -> Path:
    return fs_utils.atomic_replace_file(source, target)


def get_active_service_port() -> int:
    raw = ""
    if IN_KODI:
        try:
            raw = xbmcgui.Window(10000).getProperty("flowproxy.active_port")
        except Exception:
            pass
    try:
        if raw:
            return int(raw)
    except (TypeError, ValueError):
        pass
    try:
        data = json.loads((get_addon_profile_dir() / "active_port.json").read_text(encoding="utf-8"))
        return int(data.get("port", 0)) or int(get_addon_setting("proxy_port", "18080"))
    except Exception:
        try:
            return int(get_addon_setting("proxy_port", "18080"))
        except ValueError:
            return 18080


def publish_active_port(port: int, tier: str = "auto") -> Path:
    target = get_addon_profile_dir() / "active_port.json"
    payload = json.dumps({"port": int(port), "pid": os.getpid()}).encode("utf-8")
    fs_utils.atomic_write_bytes(target, payload, mode=0o600)
    if IN_KODI:
        try:
            window = xbmcgui.Window(10000)
            window.setProperty("flowproxy.active_port", str(int(port)))
            window.setProperty("flowproxy.device_profile", str(tier))
        except Exception:
            pass
    return target


def clear_active_port() -> None:
    try:
        (get_addon_profile_dir() / "active_port.json").unlink()
    except OSError:
        pass
    if IN_KODI:
        try:
            window = xbmcgui.Window(10000)
            window.clearProperty("flowproxy.active_port")
            window.clearProperty("flowproxy.device_profile")
        except Exception:
            pass


def create_verified_ssl_context() -> ssl.SSLContext:
    """Devuelve singleton inmutable de contexto SSL con verificación TLS."""
    global _VERIFIED_SSL_CTX
    if _VERIFIED_SSL_CTX is None:
        with _SSL_CTX_LOCK:
            if _VERIFIED_SSL_CTX is None:
                _VERIFIED_SSL_CTX = ssl.create_default_context()
    return _VERIFIED_SSL_CTX


def fetch_external_asset(source: str, *, max_bytes: int = 10 * 1024 * 1024,
                         verify_tls: bool = True, timeout: float = 15.0) -> bytes:
    raw = str(source or "").strip()
    if not raw:
        raise ValueError("Fuente vacía")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme in ("http", "https"):
        if parsed.scheme != "https":
            raise ValueError("Solo se permiten fuentes HTTPS")
        ctx = create_verified_ssl_context() if verify_tls else create_insecure_ssl_context()
        req = urllib.request.Request(raw, headers={"User-Agent": "FlowProxy/2"})
        with urllib.request.urlopen(req, timeout=float(timeout), context=ctx) as response:
            chunks = []
            total = 0
            while True:
                chunk = response.read(16384)
                if not chunk:
                    break
                total += len(chunk)
                if total > int(max_bytes):
                    raise ValueError("Activo externo demasiado grande")
                chunks.append(chunk)
            return b"".join(chunks)
    data = fs_utils.translate_special_path(raw).read_bytes()
    if len(data) > int(max_bytes):
        raise ValueError("Activo externo demasiado grande")
    return data


def validate_not_forbidden_epg(source: str) -> None:
    value = str(source or "").lower()
    forbidden = ("epg" + "share01", "play" + "me", "sen" + "sa", "tele" + "centro", "cl" + "aro", "d" + "go")
    if any(token in value for token in forbidden):
        raise ValueError("Fuente EPG no permitida")
