"""
Flow CDN token v2 + M11 session authentication helpers.

This module is deliberately self-contained: it only uses the Python standard
library plus the small local helpers in :mod:`.utils`.  It never logs tokens,
response bodies or credential values.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import threading
import time
from typing import Any, Dict, Optional, Union
import urllib.error
import urllib.parse
import urllib.request

from .fs_utils import atomic_write_bytes
from .snapshot_sync import decode_snapshot_payload, fetch_remote_snapshot, sync_flow_credentials_snapshot
from .utils import (
    create_insecure_ssl_context,
    fetch_external_asset,
    get_addon_profile_dir,
    get_addon_setting,
    log_warn,
)

FLOW_ORIGIN = "https://portal.app.flow.com.ar"
FLOW_REFERER = "https://portal.app.flow.com.ar/"
FLOW_STV_ORIGIN = "https://smarttv.app.flow.com.ar"
FLOW_STV_REFERER = "https://smarttv.app.flow.com.ar/"
SESSION_URL = "https://cdn.bo.flow.com.ar/users/node/0/api/v1/session"
CDN_TOKEN_GENERATOR_URL = "https://cdn-token.app.flow.com.ar/cdntoken/v2/generator"
FLOW_AR_SEED_HOSTS = ("cdn.cvattv.com.ar", "chromecast.cvattv.com.ar")
SESSION_REFRESH_MARGIN_SECONDS = 300.0
SESSION_KEEPALIVE_INTERVAL_SECONDS = 4 * 3600.0
SESSION_CACHE_FILENAME = "flow_session_cache.json"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/132.0.0.0 Safari/537.36"
)

_REDIRECT_CODES = (301, 302, 303, 307, 308)
_SESSION_FALLBACK_TTL_SECONDS = 3600.0
_CREDENTIAL_IMPORT_COOLDOWN_SECONDS = 30.0
_M11_AUTH_BACKOFF_SECONDS = 900.0
_M11_RATE_LIMIT_BACKOFF_SECONDS = 300.0
_REMOTE_PULL_COOLDOWN_SECONDS = 300.0
_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_REDIRECTS = 5

_SEED_PROFILE_RX = re.compile(
    r"/SA_Live_dash_(?:cenc(?:_[^/]+)?|enc_[^/]+)/"
)
_SEED_PROFILE_REPLACEMENT = "/SA_Live_dash_enc/"


def normalize_flow_seed_url(url: str) -> str:
    """Normalize a Flow AR seed URL to the canonical ``SA_Live_dash_enc`` path.

    Only the canonical Flow AR hosts are rewritten.  Any pre-existing
    ``cdntoken`` query parameter is removed (other query parameters survive).
    """
    raw = str(url or "")
    if not raw:
        return raw
    try:
        parts = urllib.parse.urlsplit(raw)
    except Exception:
        return raw

    host = str(parts.hostname or "").lower()
    if host not in FLOW_AR_SEED_HOSTS:
        return raw

    path = _SEED_PROFILE_RX.sub(_SEED_PROFILE_REPLACEMENT, parts.path)
    query = parts.query
    if query:
        try:
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
            filtered = [(key, value) for key, value in pairs if key.lower() != "cdntoken"]
            query = urllib.parse.urlencode(filtered, doseq=True)
        except Exception:
            query = ""

    return urllib.parse.urlunsplit(parts._replace(path=path, query=query))


def _credential_candidates():
    env_path = os.environ.get("FLOW_CREDENTIALS_PATH")
    if env_path:
        yield Path(env_path).expanduser()

    try:
        yield get_addon_profile_dir("service.iptv.flowproxy") / "flow_credentials.json"
    except Exception:
        pass

    try:
        yield Path.home() / ".flow_cache" / "flow_credentials.json"
    except (RuntimeError, OSError):
        pass

    ext_storage = os.environ.get("EXTERNAL_STORAGE")
    if ext_storage:
        try:
            yield Path(ext_storage) / "Download" / "flow_credentials.json"
        except OSError:
            pass
    try:
        yield Path("/sdcard/Download/flow_credentials.json")
    except OSError:
        pass

    try:
        yield Path.home() / "flow_credentials.json"
    except (RuntimeError, OSError):
        pass


def find_flow_credentials_path() -> Optional[Path]:
    """Return the first existing Flow credentials file, in contract order."""
    for candidate in _credential_candidates():
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _jwt_exp(token: str, fallback_ttl: float = _SESSION_FALLBACK_TTL_SECONDS) -> float:
    """Decode a JWT ``exp`` without validating the signature (fallback TTL)."""
    now = time.time()
    try:
        parts = str(token or "").split(".")
        if len(parts) >= 2:
            payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")))
            if isinstance(payload, dict):
                exp = float(payload.get("exp") or 0)
                if exp > 0:
                    return exp
    except Exception:
        pass
    return now + float(fallback_ttl)


def _cred_fingerprint(credentials: Dict[str, Any]) -> str:
    tok = str(credentials.get("userDeviceToken") or "")
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16] if tok else ""


def _is_stationary_credentials(credentials: Dict[str, Any]) -> bool:
    """Return True when *credentials* belong to a stationary (SmartTV) device."""
    device_info = credentials.get("deviceInfo") or {}
    if not isinstance(device_info, dict):
        return False
    device_type = str(device_info.get("type") or "").lower()
    return device_type == "stationary"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib's automatic redirects so POST redirects stay POST."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _response_status(response: Any) -> int:
    status = None
    for attr in ("status", "status_code", "code"):
        status = getattr(response, attr, None)
        if status is not None:
            break
    if status is None:
        getcode = getattr(response, "getcode", None)
        if callable(getcode):
            try:
                status = getcode()
            except Exception:
                status = None
    try:
        return int(status or 0)
    except (TypeError, ValueError):
        return 0


def _response_headers(response: Any) -> Any:
    headers = getattr(response, "headers", None)
    if headers is not None:
        return headers
    info = getattr(response, "info", None)
    if callable(info):
        try:
            return info()
        except Exception:
            return {}
    return {}


def _header_value(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        try:
            value = getter(name)
            if value is not None:
                return str(value)
        except Exception:
            pass
    try:
        for key, value in headers:
            if str(key).lower() == name.lower():
                return str(value)
    except (TypeError, ValueError):
        pass
    return None


def _close_response(response: Any) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


class FlowCdnTokenManager:
    """Thread-safe provider for Flow M11 session JWTs and CDN tokens."""

    def __init__(
        self,
        credentials_path: Optional[Union[str, Path]] = None,
        opener: Optional[Any] = None,
        ssl_ctx: Optional[ssl.SSLContext] = None,
    ):
        self._lock = threading.RLock()
        self._session_refresh_lock = threading.RLock()
        self._credentials_path: Optional[Path] = (
            Path(credentials_path) if credentials_path else None
        )
        self._custom_opener = opener
        self._urllib_opener: Optional[urllib.request.OpenerDirector] = None
        self.ssl_ctx = ssl_ctx if ssl_ctx is not None else create_insecure_ssl_context()

        self._credentials: Dict[str, Any] = {}
        self._cred_stat_sig: Optional[tuple] = None
        self._session_jwt: Optional[str] = None
        self._session_exp: float = 0.0
        self._last_session_refresh_ts: float = 0.0
        self._auth_backoff_until: float = 0.0
        self._last_import_attempt: float = 0.0
        self._last_remote_pull_mono: float = 0.0
        self.is_configured: bool = False

        # Disk-only load: never perform network I/O from the constructor.
        self._load_from_disk()

    # ------------------------------------------------------------------ disk
    def _load_from_disk(self) -> bool:
        path = self._credentials_path
        if path is None:
            path = find_flow_credentials_path()
        if path is None:
            return False
        return self._load_from_path(path)

    def _session_cache_path(self) -> Optional[Path]:
        if self._credentials_path is not None:
            return self._credentials_path.parent / SESSION_CACHE_FILENAME
        try:
            return (
                get_addon_profile_dir("service.iptv.flowproxy")
                / SESSION_CACHE_FILENAME
            )
        except Exception:
            return None

    def _load_session_cache(self) -> None:
        cache_path = self._session_cache_path()
        if cache_path is None:
            return
        try:
            if not cache_path.is_file():
                return
            with open(str(cache_path), "r", encoding="utf-8") as handle:
                doc = json.load(handle)
            if not isinstance(doc, dict):
                return
            if doc.get("cred_sha") != _cred_fingerprint(self._credentials):
                return
            session = doc.get("session")
            if not isinstance(session, str) or not session:
                return
            exp = float(doc.get("exp") or 0)
            if time.time() < (exp - SESSION_REFRESH_MARGIN_SECONDS):
                self._session_jwt = str(session)
                self._session_exp = exp
                try:
                    refreshed = float(doc.get("refreshed_at") or 0.0)
                except (TypeError, ValueError):
                    refreshed = 0.0
                if refreshed <= 0.0:
                    try:
                        refreshed = float(cache_path.stat().st_mtime)
                    except OSError:
                        refreshed = 0.0
                self._last_session_refresh_ts = refreshed
        except Exception:
            pass

    def _save_session_cache(self) -> None:
        cache_path = self._session_cache_path()
        if cache_path is None or not self._session_jwt:
            return
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {
                    "session": self._session_jwt,
                    "exp": self._session_exp,
                    "refreshed_at": self._last_session_refresh_ts or time.time(),
                    "cred_sha": _cred_fingerprint(self._credentials),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            atomic_write_bytes(cache_path, payload, mode=0o600)
        except Exception:
            pass

    def _load_from_path(self, path: Path) -> bool:
        try:
            st = path.stat()
            stat_sig: Optional[tuple] = (st.st_mtime_ns, st.st_size)
        except OSError:
            stat_sig = None
        try:
            with open(str(path), "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError, TypeError):
            return False
        if not isinstance(data, dict) or not data:
            return False
        with self._lock:
            old_fp = _cred_fingerprint(self._credentials)
            new_fp = _cred_fingerprint(data)
            self._credentials = data
            self._credentials_path = Path(path)
            self._cred_stat_sig = stat_sig
            self.is_configured = True
            if old_fp and new_fp and old_fp != new_fp:
                self._session_jwt = None
                self._session_exp = 0.0
                self._last_session_refresh_ts = 0.0
            self._auth_backoff_until = 0.0
            self._load_session_cache()
        return True

    def _reload_if_disk_changed(self) -> bool:
        """Reload credentials if the file on disk changed or appeared."""
        with self._lock:
            path = self._credentials_path or find_flow_credentials_path()
            if path is None:
                return False
            try:
                st = path.stat()
                sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                return False
            if self.is_configured and sig == self._cred_stat_sig:
                return False
            return self._load_from_path(path)

    def refresh_credentials_from_source(self, force: bool = False) -> bool:
        """Pull remote credentials when configured; respects cooldown unless forced."""
        with self._lock:
            try:
                source = str(get_addon_setting("flow_credentials_source", "") or "").strip()
                dat_key = str(get_addon_setting("flow_credentials_key", "") or "").strip()
            except Exception:
                return False
            if not source:
                return False
            now_mono = time.monotonic()
            if (
                not force
                and self._last_remote_pull_mono > 0.0
                and (now_mono - self._last_remote_pull_mono) < _REMOTE_PULL_COOLDOWN_SECONDS
            ):
                return False
            self._last_remote_pull_mono = now_mono

            target = self._credentials_path or find_flow_credentials_path()
            if target is None:
                target = get_addon_profile_dir("service.iptv.flowproxy") / "flow_credentials.json"

        try:
            changed = sync_flow_credentials_snapshot(target, source, dat_key=dat_key)
        except Exception as exc:
            log_warn("No se pudieron sincronizar credenciales Flow: %s" % type(exc).__name__)
            return False
        if changed:
            self._load_from_path(target)
            with self._lock:
                self._auth_backoff_until = 0.0
        return bool(changed)

    def load_credentials(self, force: bool = False) -> bool:
        """Load credentials from disk, importing the configured source if needed."""
        with self._lock:
            if self.is_configured and not force:
                return True

            path = self._credentials_path
            if path is None:
                path = find_flow_credentials_path()
            if path is not None and self._load_from_path(path):
                return True

            source = ""
            try:
                source = str(get_addon_setting("flow_credentials_source", "") or "").strip()
            except Exception:
                source = ""
            if not source:
                return self.is_configured

            now = time.monotonic()
            if not force and now - self._last_import_attempt < _CREDENTIAL_IMPORT_COOLDOWN_SECONDS:
                return self.is_configured
            self._last_import_attempt = now

            try:
                dat_key = str(get_addon_setting("flow_credentials_key", "") or "").strip()
            except Exception:
                dat_key = ""

            target = self._credentials_path
            if target is None:
                target = (
                    get_addon_profile_dir("service.iptv.flowproxy")
                    / "flow_credentials.json"
                )

        try:
            if "#" in source:
                parsed = fetch_remote_snapshot(source, dat_key=dat_key, max_bytes=512 * 1024)
                if not isinstance(parsed, dict) or not parsed:
                    raise ValueError("Credenciales Flow inválidas")
            else:
                raw = fetch_external_asset(source, max_bytes=512 * 1024, verify_tls=True)
                parsed = decode_snapshot_payload(raw, dat_key=dat_key) if dat_key else json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict) or not parsed:
                    raise ValueError("Credenciales Flow inválidas")

            target.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(parsed, separators=(",", ":")).encode("utf-8")
            atomic_write_bytes(target, payload, mode=0o600)
            try:
                st = target.stat()
                stat_sig: Optional[tuple] = (st.st_mtime_ns, st.st_size)
            except OSError:
                stat_sig = None
            with self._lock:
                self._credentials = parsed
                self._credentials_path = target
                self._cred_stat_sig = stat_sig
                self.is_configured = True
                self._auth_backoff_until = 0.0
            return True
        except Exception as exc:
            # Never include the source URL or credentials in logs.
            log_warn(
                "No se pudieron importar credenciales Flow: %s"
                % type(exc).__name__
            )
            with self._lock:
                return self.is_configured

    def reload(self) -> bool:
        """Drop cached session state and force a remote/disk credentials reload."""
        with self._lock:
            self._session_jwt = None
            self._session_exp = 0.0
            self._last_session_refresh_ts = 0.0
            self._auth_backoff_until = 0.0
            cache_path = self._session_cache_path()
            if cache_path is not None:
                try:
                    if cache_path.exists():
                        cache_path.unlink()
                except OSError:
                    pass
            try:
                source = str(get_addon_setting("flow_credentials_source", "") or "").strip()
            except Exception:
                source = ""
        if source:
            self.refresh_credentials_from_source(force=True)
        return self.load_credentials(force=True)

    # ------------------------------------------------------------------ http
    def _get_urllib_opener(self) -> urllib.request.OpenerDirector:
        with self._lock:
            if self._urllib_opener is None:
                self._urllib_opener = urllib.request.build_opener(
                    _NoRedirectHandler(),
                    urllib.request.HTTPSHandler(context=self.ssl_ctx),
                )
            return self._urllib_opener

    def _open_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> Any:
        request = urllib.request.Request(
            url, data=body, headers=headers, method=method
        )
        opener = self._custom_opener
        try:
            if opener is not None:
                open_fn = getattr(opener, "open", None)
                if callable(open_fn):
                    try:
                        return open_fn(request, timeout=timeout)
                    except TypeError:
                        return open_fn(request)
                if callable(opener):
                    try:
                        return opener(request, timeout=timeout)
                    except TypeError:
                        return opener(request)
            return self._get_urllib_opener().open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            # 3xx/4xx/5xx are normal control-flow responses here.
            return exc

    def _read_response_body(self, response: Any) -> bytes:
        read_fn = getattr(response, "read", None)
        if callable(read_fn):
            try:
                data = read_fn(_MAX_RESPONSE_BYTES)
            except TypeError:
                try:
                    data = read_fn()
                except Exception:
                    data = b""
            except Exception:
                data = b""
            if isinstance(data, bytes):
                return data[:_MAX_RESPONSE_BYTES]
            if isinstance(data, str):
                return data.encode("utf-8")[:_MAX_RESPONSE_BYTES]
            return b""
        data = getattr(response, "body", b"")
        if isinstance(data, bytes):
            return data[:_MAX_RESPONSE_BYTES]
        if isinstance(data, str):
            return data.encode("utf-8")[:_MAX_RESPONSE_BYTES]
        return b""

    def _execute(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ):
        """Execute a request following every redirect manually (POST stays POST)."""
        current_url = url
        current_method = method
        current_body = body
        last_status = 0
        last_headers: Any = {}
        last_payload = b""

        for attempt in range(_MAX_REDIRECTS + 1):
            response = self._open_request(
                current_method, current_url, headers, current_body, timeout
            )
            try:
                status = _response_status(response)
                response_headers = _response_headers(response)

                location = None
                if status in _REDIRECT_CODES:
                    location = _header_value(response_headers, "Location")

                if location and attempt < _MAX_REDIRECTS:
                    current_url = urllib.parse.urljoin(current_url, str(location))
                    continue

                payload = self._read_response_body(response)
                last_status, last_headers, last_payload = status, response_headers, payload
                return status, response_headers, payload, current_url
            finally:
                _close_response(response)

        return last_status, last_headers, last_payload, current_url

    # ------------------------------------------------------------- identifiers
    def _request_id(self) -> str:
        with self._lock:
            credentials = dict(self._credentials or {})
        user_value: Any = credentials.get("user")
        if isinstance(user_value, dict):
            for key in ("id", "userId", "user_id", "username", "email", "name"):
                value = user_value.get(key)
                if value not in (None, ""):
                    user_value = value
                    break
            else:
                user_value = ""
        if user_value is None:
            user_value = ""
        device_id = credentials.get("deviceId")
        if device_id is None:
            device_id = ""
        if _is_stationary_credentials(credentials):
            return "Flow|STV|4.44.4|%s|%s|%d" % (
                user_value,
                device_id,
                int(time.time() * 1000),
            )
        return "Flow|WEB|4.44.1|%s|%s|%d" % (
            user_value,
            device_id,
            int(time.time() * 1000),
        )

    def _base_headers(self) -> Dict[str, str]:
        with self._lock:
            credentials = dict(self._credentials or {})
        if _is_stationary_credentials(credentials):
            origin = FLOW_STV_ORIGIN
            referer = FLOW_STV_REFERER
        else:
            origin = FLOW_ORIGIN
            referer = FLOW_REFERER
        return {
            "User-Agent": USER_AGENT,
            "Origin": origin,
            "Referer": referer,
            "x-request-id": self._request_id(),
        }

    # -------------------------------------------------------------- M11 session
    def get_session_jwt(
        self,
        force_refresh: bool = False,
        timeout: float = 10.0,
        allow_remote_pull: bool = True,
    ) -> Optional[str]:
        """Return a valid M11 session JWT, refreshing single-flight without holding ``_lock`` over I/O."""
        with self._lock:
            self._reload_if_disk_changed()
            if (
                not force_refresh
                and self._session_jwt
                and time.time()
                < (self._session_exp - SESSION_REFRESH_MARGIN_SECONDS)
            ):
                return self._session_jwt
            if time.monotonic() < self._auth_backoff_until:
                return None

        with self._session_refresh_lock:
            can_pull = bool(allow_remote_pull)
            for _attempt in range(2):
                with self._lock:
                    self._reload_if_disk_changed()
                    if (
                        not force_refresh
                        and _attempt == 0
                        and self._session_jwt
                        and time.time()
                        < (self._session_exp - SESSION_REFRESH_MARGIN_SECONDS)
                    ):
                        return self._session_jwt
                    if time.monotonic() < self._auth_backoff_until:
                        return None
                    has_creds = bool(self._credentials)

                if not has_creds:
                    self.load_credentials()

                with self._lock:
                    credentials = dict(self._credentials or {})
                    if not credentials:
                        return None
                    headers = self._base_headers()

                payload = {
                    "userDeviceToken": credentials.get("userDeviceToken"),
                    "profile": credentials.get("profile"),
                    "deviceInfo": credentials.get("deviceInfo"),
                }
                try:
                    body = json.dumps(
                        payload, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                except (TypeError, ValueError):
                    return None

                headers["Content-Type"] = "application/json"
                headers["Accept"] = "application/json, text/plain, */*"

                try:
                    status, resp_headers, raw_body, _final_url = self._execute(
                        "POST", SESSION_URL, headers, body, float(timeout)
                    )
                except Exception as exc:
                    log_warn(
                        "Flow M11 session falló: %s" % type(exc).__name__
                    )
                    return None

                if status == 429:
                    retry_after = _M11_RATE_LIMIT_BACKOFF_SECONDS
                    raw_ra = _header_value(resp_headers, "Retry-After")
                    if raw_ra:
                        try:
                            retry_after = max(60.0, min(3600.0, float(raw_ra.strip())))
                        except ValueError:
                            retry_after = _M11_RATE_LIMIT_BACKOFF_SECONDS
                    with self._lock:
                        self._auth_backoff_until = time.monotonic() + retry_after
                    log_warn("Flow M11 session devolvió HTTP 429 (backoff %.0fs)" % retry_after)
                    return None

                if status < 200 or status >= 300:
                    code = None
                    try:
                        parsed = json.loads(raw_body.decode("utf-8"))
                        if isinstance(parsed, dict):
                            errors = parsed.get("errors")
                            if (
                                isinstance(errors, list)
                                and errors
                                and isinstance(errors[0], dict)
                            ):
                                code = errors[0].get("code")
                    except Exception:
                        code = None
                    if status == 403:
                        if can_pull and self.refresh_credentials_from_source(force=False):
                            can_pull = False
                            force_refresh = True
                            continue
                        with self._lock:
                            self._auth_backoff_until = time.monotonic() + _M11_AUTH_BACKOFF_SECONDS
                    if code is not None and re.fullmatch(
                        r"[A-Za-z0-9_-]{1,16}", str(code)
                    ):
                        log_warn(
                            "Flow M11 session devolvió HTTP %s (code=%s)"
                            % (status, code)
                        )
                    else:
                        log_warn("Flow M11 session devolvió HTTP %s" % status)
                    return None

                token: Optional[str] = None
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                    if isinstance(parsed, dict):
                        tokens = parsed.get("tokens")
                        if not isinstance(tokens, dict):
                            data = parsed.get("data")
                            if isinstance(data, dict):
                                tokens = data.get("tokens")
                        if isinstance(tokens, dict):
                            token = tokens.get("session")
                except (ValueError, UnicodeDecodeError):
                    token = None

                if not token:
                    log_warn("Flow M11 session sin token de sesión")
                    return None

                token_str = str(token)
                token_exp = _jwt_exp(token_str, _SESSION_FALLBACK_TTL_SECONDS)
                with self._lock:
                    self._session_jwt = token_str
                    self._session_exp = token_exp
                    self._last_session_refresh_ts = time.time()
                    self._auth_backoff_until = 0.0
                    self._save_session_cache()
                    return self._session_jwt
            return None

    def maybe_keepalive(
        self,
        interval_seconds: float = SESSION_KEEPALIVE_INTERVAL_SECONDS,
        timeout: float = 10.0,
    ) -> bool:
        """Refresh M11 session every ``interval_seconds`` without holding ``_lock`` during I/O."""
        with self._lock:
            self._reload_if_disk_changed()
            configured = self.is_configured

        if not configured:
            try:
                source = str(get_addon_setting("flow_credentials_source", "") or "").strip()
            except Exception:
                source = ""
            if source:
                self.refresh_credentials_from_source(force=False)

        with self._lock:
            if not self.is_configured:
                return False
            now = time.time()
            needs_refresh = (
                not self._session_jwt
                or now >= (self._session_exp - SESSION_REFRESH_MARGIN_SECONDS)
                or self._last_session_refresh_ts <= 0.0
                or (now - self._last_session_refresh_ts) >= float(interval_seconds)
            )
            if not needs_refresh:
                return False

        token = self.get_session_jwt(
            force_refresh=True,
            timeout=timeout,
            allow_remote_pull=True,
        )
        return bool(token)

    # ---------------------------------------------------------------- CDN token
    def _request_cdn_token(
        self,
        normalized_url: str,
        session_jwt: str,
        timeout: float,
    ):
        query = urllib.parse.quote(normalized_url, safe="")
        target = "%s?path=%s" % (CDN_TOKEN_GENERATOR_URL, query)
        headers = self._base_headers()
        headers["Authorization"] = "Bearer %s" % session_jwt
        headers["Accept"] = "application/json, text/plain, */*"

        try:
            status, _headers, body, _final_url = self._execute(
                "GET", target, headers, None, float(timeout)
            )
        except Exception as exc:
            log_warn("Flow CDN token falló: %s" % type(exc).__name__)
            return 0, None

        token: Optional[str] = None
        if status == 200:
            try:
                parsed = json.loads(body.decode("utf-8"))
                if isinstance(parsed, dict):
                    token = parsed.get("token")
            except (ValueError, UnicodeDecodeError):
                token = None
        if token is not None and not isinstance(token, str):
            token = str(token)
        return status, token

    def get_cdn_token(
        self,
        mpd_url: str,
        timeout: float = 8.0,
    ) -> Optional[str]:
        """Return the raw ``cdntoken`` for *mpd_url*, refreshing M11 on 401 (no ``_lock`` over I/O)."""
        normalized_url = normalize_flow_seed_url(mpd_url)
        session_jwt = self.get_session_jwt(timeout=timeout)
        if not session_jwt:
            return None

        status, token = self._request_cdn_token(
            normalized_url, session_jwt, timeout
        )
        if status == 401:
            session_jwt = self.get_session_jwt(
                force_refresh=True, timeout=timeout
            )
            if not session_jwt:
                return None
            status, token = self._request_cdn_token(
                normalized_url, session_jwt, timeout
            )

        if status != 200 or not token:
            return None
        return token

    def sign_seed_url(self, seed_url: str, timeout: float = 8.0) -> str:
        """Return *seed_url* normalized and signed with ``?cdntoken=...``."""
        normalized_url = normalize_flow_seed_url(seed_url)
        token = self.get_cdn_token(normalized_url, timeout=timeout)
        if not token:
            return normalized_url
        parts = urllib.parse.urlsplit(normalized_url)
        query = parts.query
        new_query = (
            "%s&cdntoken=%s" % (query, token) if query
            else "cdntoken=%s" % token
        )
        return urllib.parse.urlunsplit(parts._replace(query=new_query))

    # ------------------------------------------------------------------ status
    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "configured": bool(self.is_configured),
                "has_session": bool(
                    self._session_jwt and time.time() < self._session_exp
                ),
            }
