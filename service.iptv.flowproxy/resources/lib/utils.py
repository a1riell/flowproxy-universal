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
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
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


def _read_resp_header(resp: Any, name: str) -> Optional[str]:
    """Lee una cabecera HTTP de manera case-insensitive sobre HTTPResponse o dicts."""
    getter = getattr(resp, "getheader", None)
    if callable(getter):
        return getter(name)
    hdrs = getattr(resp, "headers", None)
    if hdrs is None:
        return None
    val = hdrs.get(name)
    if val is not None:
        return val
    low = name.lower()
    for k, v in hdrs.items():
        if str(k).lower() == low:
            return v
    return None


class _PooledStreamResponse:
    """Stream wrapper sobre HttpKeepAlivePool que reutiliza socket solo en EOF limpio."""

    def __init__(
        self,
        pool: "HttpKeepAlivePool",
        key: Tuple[str, str, int],
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        method: str,
    ) -> None:
        self._pool = pool
        self._key = key
        self._conn = conn
        self._resp = resp
        self._method = method.upper()
        self.status = int(resp.status)
        self.headers = resp.headers
        self.reason = getattr(resp, "reason", "") or ""
        raw_clen = _read_resp_header(resp, "Content-Length")
        clen_str = str(raw_clen).strip() if raw_clen is not None else ""
        self._content_length: Optional[int] = int(clen_str) if clen_str.isdigit() else None
        conn_hdr = str(_read_resp_header(resp, "Connection") or "").lower()
        self._will_close = bool(getattr(resp, "will_close", False)) or ("close" in conn_hdr)
        self._bytes_read = 0
        self._eof = self._method == "HEAD"
        self._error = False
        self._closed = False
        self._close_lock = threading.Lock()

    def read(self, n: int = -1) -> bytes:
        """Lee hasta ``n`` bytes del stream, marcando EOF limpio si corresponde."""
        if self._closed:
            return b""
        if self._method == "HEAD":
            self._eof = True
            return b""
        try:
            amt = None if (n is None or n < 0) else n
            data = self._resp.read(amt)
        except Exception:
            self._error = True
            raise
        self._bytes_read += len(data)
        resp_closed = bool(getattr(self._resp, "isclosed", lambda: False)())
        if self._content_length is not None:
            if self._bytes_read == self._content_length and resp_closed:
                self._eof = True
            elif not data and self._bytes_read < self._content_length:
                self._error = True
        elif resp_closed:
            self._eof = True
        return data

    def close(self) -> None:
        """Cierra el stream y devuelve la conexión al pool solo si alcanzó EOF limpio."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True

        if (self._method == "HEAD" or self._content_length == 0) and not self._error:
            try:
                if self._method == "HEAD" or not bool(getattr(self._resp, "isclosed", lambda: False)()):
                    leftover = self._resp.read()
                    if leftover:
                        self._bytes_read += len(leftover)
                if self._method == "HEAD" or self._bytes_read == self._content_length:
                    self._eof = True
            except Exception:
                self._error = True

        resp_closed = bool(getattr(self._resp, "isclosed", lambda: False)())
        truncated = (
            self._method != "HEAD"
            and self._content_length is not None
            and self._bytes_read != self._content_length
        )
        can_reuse = (
            not self._error
            and not self._will_close
            and not truncated
            and (self._eof or resp_closed)
            and getattr(self._conn, "sock", None) is not None
        )
        try:
            self._resp.close()
        except Exception:
            pass
        if can_reuse:
            self._pool._release(self._key, self._conn)
        else:
            self._pool._close_quietly(self._conn)

    def __enter__(self) -> "_PooledStreamResponse":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is not None:
            self._error = True
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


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
        current_headers = dict(headers) if headers else None
        if max_bytes is not None and max_bytes < 0:
            max_bytes = None
        effective_max_redirects = (
            self.default_max_redirects if max_redirects is None else int(max_redirects)
        )
        hops = max(0, effective_max_redirects) if follow_redirects else 0
        sensitive_headers = ("authorization", "cookie", "proxy-authorization")

        for _ in range(hops + 1):
            resp = self._send_once(
                current_method,
                current_url,
                headers=current_headers,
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
            previous_parts = urllib.parse.urlsplit(current_url)
            next_url = urllib.parse.urljoin(current_url, location)
            next_parts = urllib.parse.urlsplit(next_url)
            if (
                previous_parts.scheme.lower() != next_parts.scheme.lower()
                or previous_parts.netloc.lower() != next_parts.netloc.lower()
            ) and current_headers:
                current_headers = {
                    key: value
                    for key, value in current_headers.items()
                    if key.lower() not in sensitive_headers
                }
            current_url = next_url
            if resp.status == 303 or (resp.status in (301, 302) and current_method not in ("GET", "HEAD")):
                current_method = "GET"
                current_body = None

        resp.final_url = current_url
        return resp

    def open_stream(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
        on_socket: Optional[Callable[[Any], None]] = None,
    ) -> _PooledStreamResponse:
        """Abre un stream HTTP/HTTPS sobre el pool sin cargar el cuerpo en RAM."""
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
        for attempt in range(2):
            conn, reused = self._acquire(key, timeout)
            try:
                if not reused:
                    self._ensure_nodelay(conn)
                if on_socket is not None:
                    sock = getattr(conn, "sock", None)
                    if sock is not None:
                        on_socket(sock)
                conn.request(method_upper, req_path, headers=req_headers)
                resp = conn.getresponse()
                if method_upper == "HEAD":
                    try:
                        resp.read()
                    except Exception:
                        pass
                return _PooledStreamResponse(
                    pool=self,
                    key=key,
                    conn=conn,
                    resp=resp,
                    method=method_upper,
                )
            except self._RETRYABLE_ERRORS:
                self._close_quietly(conn)
                if reused and attempt == 0:
                    continue
                raise
            except Exception:
                self._close_quietly(conn)
                raise

        raise RuntimeError(f"Fallo inesperado abriendo stream {method_upper} {host}")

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
                    if str(p):
                        try:
                            p.mkdir(parents=True, exist_ok=True)
                        except OSError:
                            pass
                        if fs_utils.is_writable_dir(p):
                            return p
        except Exception:
            pass
    # Fallback para entorno standalone / pruebas
    try:
        fallback = fs_utils.get_addon_profile_dir(addon_id)
        if fs_utils.is_writable_dir(fallback):
            return fallback
    except (RuntimeError, OSError):
        pass
    candidates: List[Path] = []
    try:
        candidates.append(Path.home() / ".flow_cache")
    except (RuntimeError, OSError):
        pass
    candidates.append(Path(tempfile.gettempdir()) / "flowproxy_kodi" / "addon_data" / addon_id)
    for candidate in candidates:
        if fs_utils.is_writable_dir(candidate):
            return candidate
    return candidates[-1]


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
                ctx = ssl.create_default_context()
                for env_name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
                    env_path = os.environ.get(env_name)
                    if not env_path:
                        continue
                    try:
                        if env_name == "SSL_CERT_FILE":
                            ctx.load_verify_locations(cafile=env_path)
                        else:
                            ctx.load_verify_locations(capath=env_path)
                    except (OSError, ssl.SSLError):
                        pass
                if ctx.cert_store_stats().get("x509_ca", 0) == 0:
                    for capath in (
                        "/apex/com.android.conscrypt/cacerts",
                        "/system/etc/security/cacerts",
                    ):
                        try:
                            ctx.load_verify_locations(capath=capath)
                        except (OSError, ssl.SSLError):
                            pass
                        if ctx.cert_store_stats().get("x509_ca", 0) > 0:
                            break
                if ctx.cert_store_stats().get("x509_ca", 0) == 0:
                    try:
                        ctx.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
                    except (OSError, ssl.SSLError):
                        pass
                _VERIFIED_SSL_CTX = ctx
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
