"""Resolución de playback/licencia Disney con límites aptos para i96d11."""
from __future__ import annotations
import base64, json, re, threading, time
from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Iterable, Optional, Tuple
from .contract import ChromeWebContract, VALID_DISNEY_BINDING_RE
from ..utils import HttpKeepAlivePool, create_verified_ssl_context, get_addon_setting
try:
    from ..device_profile import get_device_profile, resolve_disney_fps, resolve_disney_resolution
except ImportError:
    get_device_profile = None
    resolve_disney_fps = None
    resolve_disney_resolution = None

MAX_BINDINGS = 64
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

class DrmEndpointKind(str, Enum):
    EVENT = "event"
    LINEAR = "linear"

@dataclass(frozen=True)
class PlaybackContext:
    manifest_url: str
    rights_context: str
    drm_endpoint_kind: DrmEndpointKind
    url_expiration: float
    rights_expiration: float
    created_at: float
    @property
    def is_url_expired(self): return time.time() >= self.url_expiration
    @property
    def is_rights_expired(self): return time.time() >= self.rights_expiration

@dataclass(frozen=True)
class BindingRecord:
    binding: str
    resource_ref: str
    resource_id: str
    content_type: str = "live"
    profile_id: str = "default"
    session_epoch: int = 1
    playback_context: Optional[PlaybackContext] = None
    last_resolved_at: float = 0.0
    resolved_variant: Tuple[str, int] = ("", 0)

class DisneyResolverBusyError(RuntimeError):
    status = 503
    retry_after = 5

class DisneyStreamResolver:
    def __init__(self, session_manager, catalog_client=None, http_pool=None, reuse_ttl_seconds: float = 240.0):
        self.session_manager = session_manager; self.catalog_client = catalog_client
        self._owns_pool = http_pool is None
        self.http_pool = http_pool or HttpKeepAlivePool(ssl_context=create_verified_ssl_context(), max_hosts=2, max_per_host=2, idle_ttl=25.0)
        self.contract = ChromeWebContract(); self.reuse_ttl_seconds = float(reuse_ttl_seconds)
        self._lock = threading.RLock(); self._records: OrderedDict[str, BindingRecord] = OrderedDict(); self._tokens: Dict[str, Tuple[str, int]] = {}; self._flight: Dict[str, threading.Condition] = {}; self._closed = False
        concurrency = 2
        try:
            concurrency = int(get_device_profile().disney_upstream_concurrency) if get_device_profile else 2
        except Exception:
            pass
        self._http_gate = threading.BoundedSemaphore(max(1, concurrency))

    def _purge(self):
        now = time.time()
        for key, rec in list(self._records.items()):
            ctx = rec.playback_context
            if ctx and (ctx.is_rights_expired or ctx.url_expiration < now): self._records.pop(key, None); self._tokens.pop(key, None)

    def register_bindings(self, entries: Iterable[Any]):
        with self._lock:
            self._purge()
            for item in entries:
                data = item if isinstance(item, dict) else getattr(item, "__dict__", {})
                binding = str(data.get("binding", ""))
                if not VALID_DISNEY_BINDING_RE.fullmatch(binding): raise ValueError("binding Disney inválido")
                res_id = str(data.get("resource_id", data.get("resourceRef", "")))
                old = self._records.get(binding)
                same_id = old is not None and old.resource_id == res_id
                rec = BindingRecord(
                    binding,
                    str(data.get("resource_ref", binding)),
                    res_id,
                    str(data.get("content_type", "linear" if binding.startswith("disney-linear-") else "live")),
                    str(data.get("profile_id", "default")),
                    int(data.get("session_epoch", 1)),
                    old.playback_context if same_id else None,
                    old.last_resolved_at if same_id else 0.0,
                    old.resolved_variant if same_id else ("", 0),
                )
                self._records[binding] = rec; self._records.move_to_end(binding)
            while len(self._records) > MAX_BINDINGS:
                key, _ = self._records.popitem(last=False); self._tokens.pop(key, None)

    def _snapshot(self):
        getter = getattr(self.session_manager, "get_access_token_snapshot", None)
        snap = getter() if getter else None
        if snap is not None: return snap.token, int(getattr(snap, "token_generation", 0))
        token = self.session_manager.get_access_token() if hasattr(self.session_manager, "get_access_token") else None
        if not token: raise RuntimeError("Disney session unavailable")
        return token, 0

    def _request(self, method, url, headers, body=None):
        if not self._http_gate.acquire(timeout=3.0): raise DisneyResolverBusyError()
        try:
            return self.http_pool.request(method, url, headers=headers, body=body, timeout=12.0, max_bytes=MAX_RESPONSE_BYTES, retry_reused=False)
        finally: self._http_gate.release()

    def _resolve_once(self, rec: BindingRecord, resolution: str, fps: int = 60):
        token, generation = self._snapshot(); payload = self.contract.build_playback_payload(rec.resource_id, rec.content_type, resolution, fps=fps, include_vp9=False)
        response = self._request("POST", self.contract.PLAYBACK_ENDPOINT, self.contract.build_playback_headers(token), json.dumps(payload).encode())
        if response.status == 401:
            err = PermissionError("Disney playback unauthorized")
            err.used_generation = generation  # type: ignore[attr-defined]
            raise err
        if response.status != 200: raise RuntimeError("Disney playback HTTP error")
        data = json.loads(response.body.decode()); stream = data.get("stream", {}); sources = stream.get("sources") or []
        source = sources[0] if sources else {}; url = source.get("slide", {}).get("url") or source.get("complete", {}).get("url")
        rights = str(stream.get("playbackRights", {}).get("playbackRightsContext", ""));
        if not url or not rights: raise RuntimeError("Disney playback response incomplete")
        expiry = time.time() + 86400.0; match = re.search(r"exp=(\d+)", url)
        if match: expiry = float(match.group(1))
        rights_expiry = expiry
        try: rights_expiry = float(json.loads(base64.urlsafe_b64decode(rights.split(".")[1] + "=="))["exp"])
        except (ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError): pass
        kind = DrmEndpointKind.LINEAR if rec.content_type == "linear" or rec.binding.startswith("disney-linear-") else DrmEndpointKind.EVENT
        return PlaybackContext(url, rights, kind, expiry, rights_expiry, time.time()), token, generation

    def resolve_manifest(self, binding: str, max_resolution: str = "1280x720", max_fps: int = 60) -> str:
        variant = (max_resolution, int(max_fps))
        deadline = time.monotonic() + 12.0
        for _attempt in range(2):
            with self._lock:
                self._purge(); rec = self._records.get(binding)
                if not rec: raise KeyError(binding)
                self._records.move_to_end(binding); ctx = rec.playback_context
                if (
                    ctx
                    and time.time() - rec.last_resolved_at < self.reuse_ttl_seconds
                    and not ctx.is_url_expired
                    and not ctx.is_rights_expired
                    and rec.resolved_variant == variant
                ):
                    return ctx.manifest_url
                cond = self._flight.get(binding)
                if cond is not None:
                    while binding in self._flight:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError(f"Timeout esperando resolución Disney '{binding}'")
                        cond.wait(timeout=min(rem, 0.5))
                    rec2 = self._records.get(binding)
                    ctx2 = rec2.playback_context if rec2 else None
                    if (
                        rec2
                        and ctx2
                        and time.time() - rec2.last_resolved_at < self.reuse_ttl_seconds
                        and not ctx2.is_url_expired
                        and not ctx2.is_rights_expired
                        and rec2.resolved_variant == variant
                    ):
                        return ctx2.manifest_url
                    continue
                cond = threading.Condition(self._lock); self._flight[binding] = cond
            try:
                try:
                    context, token, generation = self._resolve_once(rec, max_resolution, fps=variant[1])
                except PermissionError as exc:
                    refresh = getattr(self.session_manager, "refresh_if_generation", None)
                    if not refresh: raise
                    with self._lock:
                        fallback_gen = self._tokens.get(binding, ("", 0))[1]
                    used_gen = getattr(exc, "used_generation", fallback_gen)
                    refresh(failed_generation=used_gen, timeout_seconds=12.0)
                    context, token, generation = self._resolve_once(rec, max_resolution, fps=variant[1])
                with self._lock:
                    current = self._records.get(binding)
                    if current:
                        self._records[binding] = BindingRecord(binding, current.resource_ref, current.resource_id, current.content_type, current.profile_id, current.session_epoch, context, time.time(), variant)
                        self._tokens[binding] = (token, generation)
                        self._records.move_to_end(binding)
                return context.manifest_url
            finally:
                with self._lock:
                    self._flight.pop(binding, None); cond.notify_all()
        raise RuntimeError(f"No se pudo resolver manifiesto Disney '{binding}'")

    def get_license_context(self, binding: str):
        with self._lock:
            self._purge(); rec = self._records.get(binding); return rec.playback_context if rec else None

    def proxy_license(self, binding: str, challenge_bytes: bytes) -> Tuple[int, bytes, Dict[str, str]]:
        ctx = self.get_license_context(binding)
        if not ctx: return 404, b"Binding context not found", {"content-type": "text/plain"}
        try:
            token, used_gen = self._snapshot()
        except Exception:
            with self._lock:
                token, used_gen = self._tokens.get(binding, ("", 0))
        if not token: return 401, b"Session unavailable", {"content-type": "text/plain"}
        endpoint = self.contract.LICENSE_LINEAR_ENDPOINT if ctx.drm_endpoint_kind == DrmEndpointKind.LINEAR else self.contract.LICENSE_EVENT_ENDPOINT
        response = self._request("POST", endpoint, self.contract.build_license_headers(token, ctx.rights_context, len(challenge_bytes)), challenge_bytes)
        if response.status == 401:
            refresh = getattr(self.session_manager, "refresh_if_generation", None)
            if refresh:
                refresh(failed_generation=used_gen, timeout_seconds=12.0)
                token, used_gen = self._snapshot()
                with self._lock:
                    self._tokens[binding] = (token, used_gen)
                response = self._request("POST", endpoint, self.contract.build_license_headers(token, ctx.rights_context, len(challenge_bytes)), challenge_bytes)
        return response.status, response.body, dict(response.headers.items()) if hasattr(response.headers, "items") else dict(response.headers or {})

    def invalidate_playback_contexts(self) -> None:
        with self._lock:
            for key, rec in list(self._records.items()):
                self._records[key] = BindingRecord(
                    rec.binding,
                    rec.resource_ref,
                    rec.resource_id,
                    rec.content_type,
                    rec.profile_id,
                    rec.session_epoch,
                    None,
                    0.0,
                    ("", 0),
                )

    def clear(self):
        with self._lock: self._records.clear(); self._tokens.clear()
    def close(self):
        if not self._closed:
            self._closed = True
            if self._owns_pool and self.http_pool is not None:
                self.http_pool.close()


class DisneyResolver:
    """Fachada de alto nivel para http_server.py (session + catalog + stream/license)."""

    def __init__(
        self,
        session_manager=None,
        catalog_client=None,
        stream_resolver: Optional[DisneyStreamResolver] = None,
        is_playing_fn: Optional[Callable[[], bool]] = None,
    ) -> None:
        from .catalog import DisneyCatalogClient
        from .session import DisneySessionManager, new_disney_http_pool

        shared_pool = (
            new_disney_http_pool()
            if (session_manager is None or catalog_client is None or stream_resolver is None)
            else None
        )
        self._shared_pool = shared_pool

        if session_manager is None:
            role = get_addon_setting("disney_session_role", "").strip().lower()
            if not role:
                try:
                    import xbmcaddon  # type: ignore[import-not-found]
                    role = str(xbmcaddon.Addon("service.iptv.flowproxy").getSetting("disney_session_role") or "").strip().lower()
                except Exception:
                    role = ""
            self.session_manager = DisneySessionManager(
                pool=shared_pool,
                role=role or "snapshot_reader",
            )
        else:
            self.session_manager = session_manager
        self.catalog_client = catalog_client or DisneyCatalogClient(
            session=self.session_manager,
            pool=shared_pool,
            is_playing_fn=is_playing_fn,
        )
        self.stream_resolver = stream_resolver or DisneyStreamResolver(
            session_manager=self.session_manager,
            catalog_client=self.catalog_client,
            http_pool=shared_pool,
        )
        self.max_resolution = "auto"
        self.refresh_settings()

    @property
    def bindings_version(self) -> str:
        return str(
            getattr(self.catalog_client, "version", "")
            or getattr(self.catalog_client, "bindings_version", "")
        )

    def refresh_settings(self) -> None:
        res = "auto"
        ttl_min = 10
        raw_res = ""
        raw_ttl = ""
        try:
            import xbmcaddon  # type: ignore[import-not-found]

            addon = xbmcaddon.Addon("service.iptv.flowproxy")
            raw_res = str(addon.getSetting("disney_max_resolution") or "").strip().lower()
            raw_ttl = str(addon.getSetting("disney_catalog_ttl_min") or "").strip()
        except Exception:
            pass
        if not raw_res or not raw_ttl:
            try:
                if not raw_res:
                    raw_res = str(get_addon_setting("disney_max_resolution", "auto") or "auto").strip().lower()
                if not raw_ttl:
                    raw_ttl = str(get_addon_setting("disney_catalog_ttl_min", "10") or "10").strip()
            except Exception:
                pass
        if raw_res in ("auto", "720p30", "720p", "1080p"):
            res = raw_res
        if raw_ttl.isdigit():
            ttl_min = max(5, min(60, int(raw_ttl)))
        self.max_resolution = res
        if hasattr(self.catalog_client, "set_ttl_minutes"):
            self.catalog_client.set_ttl_minutes(ttl_min)

    def set_on_refreshed(self, callback) -> None:
        if hasattr(self.catalog_client, "set_on_refreshed"):
            self.catalog_client.set_on_refreshed(callback)

    def get_bindings(self, allow_stale: bool = True) -> Dict[str, Dict[str, Any]]:
        return dict(self.catalog_client.get_bindings(allow_stale=allow_stale) or {})

    def refresh(self, force: bool = True) -> Dict[str, Dict[str, Any]]:
        self.catalog_client.refresh(force=force)
        bindings = self.get_bindings(allow_stale=True)
        if bindings:
            self.stream_resolver.register_bindings(
                [{**v, "binding": k} for k, v in bindings.items() if isinstance(v, dict)]
            )
        return bindings

    def resolve_stream(self, binding: str) -> str:
        bindings = self.get_bindings(allow_stale=True)
        if binding not in bindings:
            raise ValueError(f"Binding Disney no encontrado: {binding}")
        self.stream_resolver.register_bindings([{**bindings[binding], "binding": binding}])
        selected = self.max_resolution
        bandwidth = 0
        fps = 60
        try:
            profile = get_device_profile() if get_device_profile else None
            if resolve_disney_resolution:
                selected, bandwidth = resolve_disney_resolution(selected, profile)
            if resolve_disney_fps:
                fps = resolve_disney_fps(self.max_resolution, profile)
        except Exception:
            pass
        wh = "1920x1080" if selected == "1080p" else "1280x720"
        try:
            return self.stream_resolver.resolve_manifest(binding, max_resolution=wh, max_fps=fps)
        except KeyError as exc:
            raise ValueError(f"Binding Disney no encontrado: {binding}") from exc

    def proxy_license(self, binding: str, challenge_bytes: bytes) -> Tuple[int, bytes, Dict[str, str]]:
        return self.stream_resolver.proxy_license(binding, challenge_bytes)

    def get_status(self) -> Dict[str, Any]:
        sess_status = self.session_manager.get_status()
        bindings = self.get_bindings(allow_stale=True)
        linear_count = sum(1 for k in bindings if str(k).startswith("disney-linear-"))
        live_count = sum(1 for k in bindings if str(k).startswith("disney-live-"))
        cat_status = (
            self.catalog_client.get_status()
            if hasattr(self.catalog_client, "get_status")
            else {}
        )
        last_sync = getattr(self.catalog_client, "_checked_at", None) or None
        return {
            "state": sess_status.get("state", "UNCONFIGURED"),
            "auth_state": sess_status.get("state", "UNCONFIGURED"),
            "token_generation": sess_status.get("token_generation", 0),
            "expires_in_seconds": sess_status.get("expires_in_seconds"),
            "linear_channels": linear_count,
            "live_events": live_count,
            "max_resolution": self.max_resolution,
            "last_explore_sync": last_sync,
            "catalog": cat_status,
        }

    def close(self) -> None:
        self.stream_resolver.close()
        if hasattr(self.catalog_client, "close"):
            self.catalog_client.close()
        if hasattr(self.session_manager, "close"):
            self.session_manager.close()
        if self._shared_pool is not None:
            try:
                self._shared_pool.close()
            except Exception:
                pass
            self._shared_pool = None
