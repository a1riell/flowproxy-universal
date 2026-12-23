"""Background service entrypoint for Kodi: service.iptv.flowproxy v2.1.12 Universal."""

from __future__ import annotations

import sys
import threading
import time
from typing import Optional

try:
    import xbmc  # type: ignore[import-not-found]
    import xbmcaddon  # type: ignore[import-not-found]
    import xbmcgui  # type: ignore[import-not-found]
    IN_KODI = True
except ImportError:
    xbmc = None  # type: ignore[assignment]
    xbmcaddon = None  # type: ignore[assignment]
    xbmcgui = None  # type: ignore[assignment]
    IN_KODI = False

from resources.lib.device_profile import detect_drm_capabilities, get_device_profile
from resources.lib.http_server import (
    FlowProxyHandler,
    ThreadedHTTPServer,
    _clear_epg_gzip_cache,
    _clear_m3u_cache,
    close_http_pools,
    create_flow_server,
    disney_active,
    get_custom_m3u_manager,
    set_cached_drm_capabilities,
)
from resources.lib.kodi_rpc import (
    ensure_pvr_iptvsimple_enabled,
    is_addon_installed,
    is_player_active,
    reload_iptv_simple,
    set_abort_event,
    set_addon_enabled,
    wait_for_pvr_settle,
)
from resources.lib.pvr_fullscreen_guard import PvrFullscreenGuard, create_kodi_player_hook
from resources.lib.prewarm_store import invalidate_playlist_snapshot
from resources.lib.pvr_provision import ProvisionResult, provision_pvr
from resources.lib.utils import (
    clear_active_port,
    get_addon_profile_dir,
    get_addon_setting,
    log_error,
    log_info,
    log_warn,
    publish_active_port,
)

ADDON_ID = "service.iptv.flowproxy"
ADDON_VERSION = "2.1.12"
DEFAULT_PORT = 18080
DISNEY_CATALOG_POLL_INTERVAL = 60.0
DISNEY_SNAPSHOT_PULL_INTERVAL = 600.0
FLOW_KEEPALIVE_POLL_INTERVAL = 300.0
FLOW_VAULT_MAINTENANCE_POLL_INTERVAL = 6 * 3600.0
DGO_MAINTENANCE_POLL_INTERVAL = 1800.0

_current_httpd: Optional[ThreadedHTTPServer] = None
_bound_port: int = DEFAULT_PORT
_PVR_REPAIR_LOCK = threading.Lock()
_stop_event = threading.Event()
_server_thread: Optional[threading.Thread] = None
_disney_pull_inflight = threading.Lock()
_flow_keepalive_inflight = threading.Lock()
_flow_vault_sync_inflight = threading.Lock()
_dgo_maint_inflight = threading.Lock()
_dgo_was_enabled: bool = False
_is_playing_state: bool = False
SHUTDOWN_JOIN_TIMEOUT = 0.6
SHUTDOWN_DEADLINE_SECONDS = 4.0
CUSTOM_M3U_PVR_RELOAD_DEBOUNCE_SECONDS = 8.0
FIRST_EPG_RETRY_DELAYS = (30.0, 60.0, 120.0)
PVR_PLAYLIST_GRACE_SECONDS = 5.0
PVR_PLAYLIST_POLL_SECONDS = 0.25
# Outcomes where another instance already reloaded PVR or the instance has not
# requested our playlist yet: no retry burst / late toggle is needed.
PVR_RELOAD_SKIP_RETRY_OUTCOMES = frozenset({"recent_peer_reload"})
_WATCHDOG_LOG_COOLDOWN = 60.0
_WATCHDOG_STATE = {"heartbeat": 0.0, "stalls": 0, "last_dead_log": 0.0}
_custom_m3u_pvr_lock = threading.Lock()
_custom_m3u_pvr_pending = False
_first_epg_retry_lock = threading.Lock()
_first_epg_retry_pending = False


def _aborted(monitor: object = None) -> bool:
    """True when the service must stop (stop_event or Kodi abortRequested)."""
    if _stop_event.is_set():
        return True
    if monitor is not None:
        try:
            if monitor.abortRequested():  # type: ignore[attr-defined]
                return True
        except Exception:
            pass
    return False


class _StopAwareMonitor:
    """Monitor proxy: abort is also signalled by stop_event (instant wakeups)."""

    def __init__(self, monitor: object = None) -> None:
        self._monitor = monitor

    def abortRequested(self) -> bool:  # noqa: N802
        return _aborted(self._monitor)

    def waitForAbort(self, timeout: float = 0) -> bool:  # noqa: N802
        if _stop_event.wait(max(0.0, float(timeout))):
            return True
        return self.abortRequested()

    def __getattr__(self, name: str):
        if self._monitor is None:
            raise AttributeError(name)
        return getattr(self._monitor, name)


def onSettingsChanged() -> None:
    """Hook de cambio de ajustes de Kodi: reinicia el circuit-breaker del mirror LAN."""
    try:
        from resources.lib.lan_mirror import reset_mirror_state

        reset_mirror_state()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"No se pudo reiniciar el estado del mirror LAN: {type(exc).__name__}")


def _create_service_monitor():
    """Crea el ``xbmc.Monitor`` del servicio con hook ``onSettingsChanged``.

    Si la subclase no puede crearse se devuelve un monitor simple (sin hook)
    para conservar el comportamiento previo sin comprometer el arranque.
    """
    base = getattr(xbmc, "Monitor", None)
    if not callable(base):
        return None
    try:

        class _FlowServiceMonitor(base):  # type: ignore[misc, valid-type]
            def onSettingsChanged(self):  # noqa: N802
                # Resolución global: limpia el cooldown del mirror LAN.
                onSettingsChanged()

        return _FlowServiceMonitor()
    except Exception:  # noqa: BLE001
        try:
            return base()
        except Exception:  # noqa: BLE001
            return None


def _sample_kodi_playing() -> bool:
    """Muestrea Player.HasMedia únicamente en el hilo principal de service.py."""
    global _is_playing_state
    playing = False
    if IN_KODI and xbmc is not None:
        try:
            get_cond = getattr(xbmc, "getCondVisibility", None)
            if callable(get_cond):
                playing = bool(get_cond("Player.HasMedia"))
        except Exception:
            playing = False
    _is_playing_state = playing
    return playing


def get_cached_is_playing() -> bool:
    """Lectura atómica sin tocar APIs C++ de Kodi (segura desde HTTP workers y daemons)."""
    return bool(_is_playing_state)


def _refresh_drm_capabilities_cache(vault_keys: Optional[int] = None) -> None:
    """Calcula DRM una sola vez en un hilo del servicio (nunca en HTTP workers)."""
    try:
        if vault_keys is None:
            from resources.lib.flow_keys import get_default_vault

            vault_keys = len(getattr(get_default_vault(), "_keys", {}) or {})
        caps = detect_drm_capabilities(vault_has_keys=int(vault_keys) > 0)
        set_cached_drm_capabilities(caps)
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso detectando capacidades DRM: {type(exc).__name__}")


def _watchdog_tick(now: Optional[float] = None) -> bool:
    """Heartbeat ligero del loop principal; detecta hilos HTTP caídos con rate-limit."""
    current = time.monotonic() if now is None else float(now)
    previous = float(_WATCHDOG_STATE.get("heartbeat") or 0.0)
    if previous and (current - previous) > 30.0:
        _WATCHDOG_STATE["stalls"] = int(_WATCHDOG_STATE.get("stalls") or 0) + 1
        log_warn(f"Watchdog: pausa de {current - previous:.1f}s en el loop principal")
    _WATCHDOG_STATE["heartbeat"] = current
    thread = _server_thread
    if thread is not None and not thread.is_alive() and not _stop_event.is_set():
        last_log = float(_WATCHDOG_STATE.get("last_dead_log") or 0.0)
        if not last_log or (current - last_log) >= _WATCHDOG_LOG_COOLDOWN:
            _WATCHDOG_STATE["last_dead_log"] = current
            log_warn("Watchdog: el hilo del servidor HTTP no está vivo")
        return False
    return True


def _valid_snapshot_on_disk(port: int) -> bool:
    """True if a valid prewarm playlist snapshot for ``port`` exists on disk."""
    try:
        from resources.lib import prewarm_store
        from resources.lib.fs_utils import get_addon_profile_dir

        snap = prewarm_store.load_playlist_snapshot(
            str(get_addon_profile_dir(ADDON_ID)),
            expected_port=int(port),
            expected_version=ADDON_VERSION,
        )
        return snap is not None and bool(snap.payload)
    except Exception:
        return False


def should_wait_for_selector() -> bool:
    """Optional legacy compatibility: wait for script.tvstack.selector only if explicitly enabled."""
    if not IN_KODI:
        return False
    return get_addon_setting("wait_for_selector", "false").strip().lower() in ("true", "1")


def wait_for_selected_mode(timeout_sec: float = 30.0) -> Optional[str]:
    """Wait up to timeout_sec for tvstack.selected_mode property in Window(10000)."""
    if not IN_KODI or xbmcgui is None or xbmc is None:
        return None

    def _read_mode() -> str:
        try:
            raw = xbmcgui.Window(10000).getProperty("tvstack.selected_mode")
            return str(raw or "").strip().lower()
        except Exception:
            return ""

    mode = _read_mode()
    if mode:
        return mode

    monitor = xbmc.Monitor()
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    while time.monotonic() < deadline:
        if monitor.waitForAbort(0.25):
            return None
        mode = _read_mode()
        if mode:
            return mode
    return None


def _active_tvstack_mode() -> str:
    if not IN_KODI or xbmcgui is None:
        return ""
    try:
        return str(xbmcgui.Window(10000).getProperty("tvstack.selected_mode") or "").strip().lower()
    except Exception:
        return ""


def get_configured_port() -> int:
    raw = get_addon_setting("proxy_port", str(DEFAULT_PORT)).strip()
    if raw.isdigit():
        val = int(raw)
        if 1024 <= val <= 65535:
            return val
    return DEFAULT_PORT


def get_bound_port() -> int:
    return _bound_port


def _is_bool_setting(key: str, default: bool = True) -> bool:
    raw = get_addon_setting(key, "true" if default else "false").strip().lower()
    return raw in ("true", "1", "yes", "on")


def _tick_disney_catalog_refresh(
    now: float,
    next_check: float,
    poll_interval: float = DISNEY_CATALOG_POLL_INTERVAL,
) -> float:
    """Poll lazy Disney+ catalog refresh every poll_interval seconds."""
    if now < next_check:
        return next_check
    updated = now + max(1.0, float(poll_interval))
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return updated
    if disney_active():
        try:
            FlowProxyHandler.maybe_refresh_disney_catalog()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso sondeando catálogo Disney+: {type(exc).__name__}")
    return updated


def _run_disney_snapshot_pull() -> None:
    try:
        from resources.lib.fs_utils import get_addon_profile_dir
        from resources.lib.snapshot_sync import sync_disney_session_snapshot

        source = get_addon_setting("disney_session_source", "").strip()
        if not source:
            return
        dat_key = get_addon_setting("disney_session_key", "").strip()
        updated = sync_disney_session_snapshot(
            get_addon_profile_dir(ADDON_ID), source, dat_key=dat_key
        )
        if updated and not _aborted():
            FlowProxyHandler.maybe_refresh_disney_catalog()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso sincronizando snapshot Disney+: {type(exc).__name__}")
    finally:
        try:
            _disney_pull_inflight.release()
        except RuntimeError:
            pass


def _tick_disney_snapshot_pull(
    now: float,
    next_check: float,
    poll_interval: float = DISNEY_SNAPSHOT_PULL_INTERVAL,
) -> float:
    """Pull remote public Disney+ snapshot when running in snapshot_reader role."""
    if now < next_check:
        return next_check
    updated = now + max(30.0, float(poll_interval))
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return updated
    if not _is_bool_setting("disney_enabled", True):
        return updated
    role = get_addon_setting("disney_session_role", "snapshot_reader").strip().lower()
    source = get_addon_setting("disney_session_source", "").strip()
    if role != "snapshot_reader" or not source:
        return updated
    if _disney_pull_inflight.acquire(blocking=False):
        threading.Thread(
            target=_run_disney_snapshot_pull,
            name="flowproxy-disney-pull",
            daemon=True,
        ).start()
    return updated


def _run_flow_keepalive() -> None:
    try:
        resolver = FlowProxyHandler.get_resolver()
        resolver.maybe_keepalive_flow()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso en keepalive Flow M11: {type(exc).__name__}")
    finally:
        try:
            _flow_keepalive_inflight.release()
        except RuntimeError:
            pass


def _tick_flow_keepalive(
    now: float,
    next_check: float,
    poll_interval: float = FLOW_KEEPALIVE_POLL_INTERVAL,
) -> float:
    """Schedule background Flow M11 keepalive check without blocking service loop."""
    if now < next_check:
        return next_check
    updated = now + max(30.0, float(poll_interval))
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return updated
    if _flow_keepalive_inflight.acquire(blocking=False):
        threading.Thread(
            target=_run_flow_keepalive,
            name="flowproxy-flow-keepalive",
            daemon=True,
        ).start()
    return updated


def _run_flow_vault_maintenance() -> None:
    try:
        source = get_addon_setting("vault_source", "").strip()
        if not source.lower().startswith("https://"):
            return
        from resources.lib.flow_keys import get_default_vault

        vault = get_default_vault()
        updated = bool(vault.sync_remote(force=False))
        if updated and not _aborted():
            try:
                invalidate_playlist_snapshot(str(get_addon_profile_dir(ADDON_ID)))
            except OSError:
                pass
            _clear_m3u_cache()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso en mantenimiento de bóveda ClearKey Flow: {type(exc).__name__}")
    finally:
        try:
            _flow_vault_sync_inflight.release()
        except RuntimeError:
            pass


def _tick_flow_vault_maintenance(
    now: float,
    next_check: float,
    poll_interval: float = FLOW_VAULT_MAINTENANCE_POLL_INTERVAL,
) -> float:
    """Periodic Flow ClearKey vault sync tick (every 6h, ETag 304, non-blocking)."""
    if now < next_check:
        return next_check
    updated = now + max(60.0, float(poll_interval))
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return updated
    source = get_addon_setting("vault_source", "").strip()
    if not source.lower().startswith("https://"):
        return updated
    if _flow_vault_sync_inflight.acquire(blocking=False):
        threading.Thread(
            target=_run_flow_vault_maintenance,
            name="flowproxy-flow-vault-sync",
            daemon=True,
        ).start()
    return updated


def _dgo_poll_interval() -> float:
    raw = get_addon_setting("dgo_snapshot_ttl_min", "30").strip()
    mins = int(raw) if raw.isdigit() else 30
    return float(max(5, min(240, mins)) * 60)


def _run_dgo_maintenance() -> None:
    try:
        if not _is_bool_setting("enable_dgo_backup", False):
            return
        dgo = FlowProxyHandler.get_dgo_resolver()
        if dgo is None:
            return
        if dgo.get_role() == "device_owner":
            dgo.renew_device_session(force=False)
        synced = dgo.sync_remote_snapshots(force=False)
        # Sólo invalidar M3U cuando cambian claves ClearKey (los tokens de sesión no van en el M3U).
        m3u_changed = isinstance(synced, dict) and bool(synced.get("keys"))
        if m3u_changed and not _aborted():
            from resources.lib.fs_utils import get_addon_profile_dir
            from resources.lib.prewarm_store import invalidate_playlist_snapshot

            try:
                invalidate_playlist_snapshot(str(get_addon_profile_dir(ADDON_ID)))
            except OSError:
                pass
            _clear_m3u_cache()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso en mantenimiento DGO: {type(exc).__name__}")
    finally:
        try:
            _dgo_maint_inflight.release()
        except RuntimeError:
            pass


def _tick_dgo_maintenance(
    now: float,
    next_check: float,
    poll_interval: Optional[float] = None,
) -> float:
    """Lazy DGO backup maintenance tick; no-op when enable_dgo_backup is false.

    Al activar ``enable_dgo_backup`` en caliente dispara un tick inmediato sin
    esperar 30 min; al desactivarlo en caliente cierra el resolver DGO.
    """
    global _dgo_was_enabled
    if not _dgo_was_enabled and now < next_check:
        return next_check
    enabled = _is_bool_setting("enable_dgo_backup", False)
    if not enabled:
        _dgo_was_enabled = False
        if getattr(FlowProxyHandler, "dgo_resolver", None) is not None:
            FlowProxyHandler.close_dgo_resolver()
        return now + 15.0
    just_enabled = not _dgo_was_enabled
    if not just_enabled and now < next_check:
        return next_check
    interval = (
        _dgo_poll_interval()
        if poll_interval is None
        else max(30.0, float(poll_interval))
    )
    updated = now + interval
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return updated
    _dgo_was_enabled = True
    if _dgo_maint_inflight.acquire(blocking=False):
        threading.Thread(
            target=_run_dgo_maintenance,
            name="flowproxy-dgo-maint",
            daemon=True,
        ).start()
    return updated


def _schedule_custom_m3u_pvr_reload(
    delay: Optional[float] = None,
) -> None:
    """Programa una recarga PVR debounced tras pasar custom_m3u de 0 a N."""
    global _custom_m3u_pvr_pending
    wait_seconds = (
        CUSTOM_M3U_PVR_RELOAD_DEBOUNCE_SECONDS
        if delay is None
        else max(0.0, float(delay))
    )
    with _custom_m3u_pvr_lock:
        if _custom_m3u_pvr_pending:
            return
        if _stop_event.is_set():
            return
        _custom_m3u_pvr_pending = True

    def _worker() -> None:
        global _custom_m3u_pvr_pending
        try:
            if _stop_event.wait(wait_seconds):
                return
            if _aborted():
                return
            with _PVR_REPAIR_LOCK:
                if _stop_event.is_set() or _aborted():
                    return
                if is_player_active():
                    return
                if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
                    return
                reload_iptv_simple(require_settled=False)
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso recarga PVR tras custom_m3u: {type(exc).__name__}")
        finally:
            with _custom_m3u_pvr_lock:
                _custom_m3u_pvr_pending = False

    try:
        threading.Thread(
            target=_worker,
            name="flowproxy-custom-m3u-pvr",
            daemon=True,
        ).start()
    except Exception as exc:  # noqa: BLE001
        with _custom_m3u_pvr_lock:
            _custom_m3u_pvr_pending = False
        log_warn(f"No se pudo programar recarga PVR custom_m3u: {type(exc).__name__}")


def _playlist_request_count(server: object) -> Optional[int]:
    """Devuelve el contador de /playlist.m3u del servidor local (None si no hay)."""
    if server is None:
        return None
    try:
        value = getattr(server, "playlist_request_count", None)
    except Exception:
        return None
    return value if isinstance(value, int) else None


def _wait_for_playlist_request(server: object, monitor: object, grace: float) -> bool:
    """Espera una gracia corta a que PVR pida nuestra playlist propia."""
    deadline = time.monotonic() + max(0.0, float(grace))
    while True:
        count = _playlist_request_count(server)
        if count is not None and count > 0:
            return True
        if _aborted(monitor):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        step = min(PVR_PLAYLIST_POLL_SECONDS, remaining)
        wait_fn = getattr(monitor, "waitForAbort", None)
        if callable(wait_fn):
            if wait_fn(step):
                return False
        else:
            time.sleep(step)


def _on_custom_m3u_slot_updated(slot: int, count: int, prev_count: int) -> None:
    """Invalidación de cachés y recarga PVR cuando custom_m3u pasa de 0 a N."""
    try:
        _clear_m3u_cache()
    except Exception:  # noqa: BLE001
        pass
    try:
        invalidate_playlist_snapshot(str(get_addon_profile_dir(ADDON_ID)))
    except OSError:
        pass
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso invalidando snapshot custom_m3u: {type(exc).__name__}")
    if prev_count == 0 and count > 0:
        _schedule_custom_m3u_pvr_reload()


def _schedule_first_epg_retries() -> None:
    """Hasta 3 reintentos (30/60/120 s) de recarga PVR tras primer EPG."""
    global _first_epg_retry_pending
    with _first_epg_retry_lock:
        if _first_epg_retry_pending:
            return
        if _stop_event.is_set():
            return
        _first_epg_retry_pending = True

    def _worker() -> None:
        global _first_epg_retry_pending
        try:
            for delay in FIRST_EPG_RETRY_DELAYS:
                if _stop_event.wait(max(0.0, float(delay))):
                    return
                if _aborted():
                    return
                if is_player_active():
                    continue
                info: dict = {}
                try:
                    with _PVR_REPAIR_LOCK:
                        if _stop_event.is_set() or _aborted() or is_player_active():
                            continue
                        if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
                            continue
                        ok = reload_iptv_simple(require_settled=False, info=info) is not False
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Reintento recarga PVR tras EPG falló: {type(exc).__name__}")
                    ok = False
                if ok or info.get("outcome") in PVR_RELOAD_SKIP_RETRY_OUTCOMES:
                    return
        finally:
            with _first_epg_retry_lock:
                _first_epg_retry_pending = False

    try:
        threading.Thread(
            target=_worker,
            name="flowproxy-first-epg-pvr-retry",
            daemon=True,
        ).start()
    except Exception as exc:  # noqa: BLE001
        with _first_epg_retry_lock:
            _first_epg_retry_pending = False
        log_warn(f"No se pudo programar reintentos PVR EPG: {type(exc).__name__}")


def _on_first_epg_ready() -> bool:
    """Recarga suave de PVR cuando aparece el primer EPG real del arranque."""
    ok = False
    try:
        with _PVR_REPAIR_LOCK:
            if _stop_event.is_set() or _aborted() or is_player_active():
                ok = False
            elif should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
                ok = False
            elif _playlist_request_count(_current_httpd) == 0:
                # PVR todavía no pidió la playlist de Flow: al cargarla pedirá
                # el EPG real ya descargado. Evita toggle temprano en arranque.
                log_info("Primer EPG listo: PVR aún no solicitó la playlist Flow; se omite recarga")
                ok = True
            else:
                info: dict = {}
                ok = reload_iptv_simple(require_settled=False, info=info) is not False
                if not ok and info.get("outcome") in PVR_RELOAD_SKIP_RETRY_OUTCOMES:
                    log_info("Primer EPG listo: recarga PVR omitida por recarga reciente de otra instancia")
                    ok = True
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso primer EPG listo: {type(exc).__name__}")
        ok = False
    if not ok:
        _schedule_first_epg_retries()
        return False
    return True


def _invalidate_caches_after_suspend(now_mono: float) -> None:
    """Invalida pools/cachés tras un wake/doze de Android TV (>60 s)."""
    log_info("Wake detectado tras suspensión > 60 s: cerrando pools e invalidando cachés")
    try:
        close_http_pools()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso cerrando pools HTTP en wake: {type(exc).__name__}")
    resolver = getattr(FlowProxyHandler, "resolver", None)
    if resolver is None:
        try:
            getter = getattr(FlowProxyHandler, "get_resolver", None)
            if callable(getter):
                resolver = getter()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso obteniendo resolver Flow en wake: {type(exc).__name__}")
    if resolver is not None:
        try:
            clear_resolver = getattr(resolver, "clear_caches", None)
            if callable(clear_resolver):
                clear_resolver()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso invalidando caché Flow en wake: {type(exc).__name__}")
    dgo = getattr(FlowProxyHandler, "dgo_resolver", None)
    if dgo is None:
        try:
            getter = getattr(FlowProxyHandler, "get_dgo_resolver", None)
            if callable(getter):
                dgo = getter()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso obteniendo resolver DGO en wake: {type(exc).__name__}")
    if dgo is not None:
        try:
            clear_dgo = getattr(dgo, "clear_caches", None)
            if callable(clear_dgo):
                clear_dgo()
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso invalidando caché DGO en wake: {type(exc).__name__}")
    try:
        _clear_m3u_cache()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso invalidando caché M3U en wake: {type(exc).__name__}")
    return now_mono


def _repair_cold_start_pvr(
    provision_changed: bool = False,
    provision_created: bool = False,
    timeout: float = 75.0,
    poll_interval: float = 1.0,
    empty_confirm_samples: int = 5,
    monitor: object = None,
    server: object = None,
) -> None:
    """Safely reload pvr.iptvsimple ONCE after CPVRManager settles if needed."""
    if not IN_KODI or xbmc is None or not hasattr(xbmc, "executeJSONRPC"):
        return
    if not _is_bool_setting("auto_config_pvr", True):
        return
    if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
        return
    if is_player_active() or not is_addon_installed("pvr.iptvsimple"):
        return

    safe_monitor = (
        monitor if isinstance(monitor, _StopAwareMonitor) else _StopAwareMonitor(monitor)
    )
    if _aborted(safe_monitor):
        return

    effective_timeout = min(float(timeout), 20.0) if provision_created else float(timeout)

    with _PVR_REPAIR_LOCK:
        settled = wait_for_pvr_settle(
            safe_monitor,
            timeout=max(1.0, effective_timeout),
            min_populated_channels=50,
            poll_seconds=max(0.05, float(poll_interval)),
            stable_required=max(1, int(empty_confirm_samples)),
        )
        if _aborted(safe_monitor):
            return
        if settled is None and not provision_created:
            return
        if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
            return
        if is_player_active():
            return
        if settled is None:
            log_info(
                "PVR aún no disponible tras provisión inicial "
                f"({effective_timeout:.1f}s); ejecutando recarga única de pvr.iptvsimple"
            )
            reload_iptv_simple(monitor=safe_monitor, require_settled=False)
            return
        _, channel_count = settled
        if channel_count >= 50:
            req_count = _playlist_request_count(server)
            if req_count is None:
                # Sin contador disponible (tests/legado): conservar criterio previo.
                if not provision_changed:
                    return
            elif req_count > 0:
                log_info(
                    f"PVR asentado (channels={channel_count}, playlist_requests={req_count}); "
                    "la playlist propia ya fue solicitada, se omite recarga"
                )
                return
            else:
                # PVR poblado (quizás por otra instancia) pero nuestra playlist
                # aún no fue pedida: dar una gracia corta al arranque de IPTV Simple.
                if _wait_for_playlist_request(
                    server, safe_monitor, PVR_PLAYLIST_GRACE_SECONDS
                ):
                    log_info(
                        f"PVR asentado (channels={channel_count}); la playlist propia "
                        f"fue solicitada durante la gracia ({_playlist_request_count(server)}), "
                        "se omite recarga"
                    )
                    return
                if _aborted(safe_monitor):
                    return
                if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
                    return
                if is_player_active():
                    return
        elif _aborted(safe_monitor):
            return
        # Only reload if PVR is empty/incomplete (e.g. initial connection failure
        # before bind or channels not loaded yet), our instance XML changed on
        # boot, or PVR never requested our playlist after the startup grace.
        log_info(
            f"PVR asentado (channels={channel_count}, changed={provision_changed}); "
            "ejecutando recarga segura única de pvr.iptvsimple"
        )
        reload_iptv_simple(monitor=safe_monitor, require_settled=False)


def _publish_port_async(port: int) -> None:
    """Publish bound port and detected tier without delaying serve_forever()."""
    try:
        profile = get_device_profile()
        publish_active_port(port, tier=profile.tier)
    except Exception:
        try:
            publish_active_port(port, tier="auto")
        except Exception:
            pass


def run_server(port: int, ready_event: Optional[threading.Event] = None) -> None:
    """Start local FlowProxy HTTP server with dynamic fallback if preferred port is busy."""
    global _current_httpd, _bound_port
    bound_ok = False
    try:
        _current_httpd, actual_port = create_flow_server(port)
        _bound_port = int(actual_port)
        bound_ok = True
    except Exception as exc:  # noqa: BLE001
        log_error(f"Error enlazando servidor HTTP en puerto {port}: {exc}")
        return
    finally:
        if ready_event is not None:
            ready_event.set()
    if not bound_ok or _current_httpd is None:
        return
    if _stop_event.is_set():
        try:
            _current_httpd.server_close()
        except Exception:
            pass
        return
    threading.Thread(
        target=_publish_port_async,
        args=(_bound_port,),
        name="flowproxy-publish-port",
        daemon=True,
    ).start()
    log_info(f"Servidor HTTP iniciado en http://127.0.0.1:{_bound_port}")
    _current_httpd.serve_forever()


def shutdown_server() -> None:
    """Cleanly stop HTTP server, close active sockets, and close upstream HTTP pools."""
    global _current_httpd, _is_playing_state, _dgo_was_enabled
    deadline = time.monotonic() + SHUTDOWN_DEADLINE_SECONDS

    def _remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    _stop_event.set()
    _is_playing_state = False
    _dgo_was_enabled = False
    httpd = _current_httpd
    if httpd is not None:
        try:
            httpd.stop_event.set()
        except Exception:
            pass
        close_socks = getattr(httpd, "close_active_sockets", None)
        if callable(close_socks):
            try:
                close_socks()
            except Exception:
                pass

        def _stop_httpd() -> None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception as exc:
                log_warn(f"Aviso deteniendo servidor HTTP: {type(exc).__name__}")

        stopper = threading.Thread(target=_stop_httpd, name="flowproxy-stop", daemon=True)
        stopper.start()
        stopper.join(timeout=_remaining())
        if callable(close_socks):
            try:
                close_socks()
            except Exception:
                pass
        _current_httpd = None
        log_info("Servidor HTTP FlowProxy detenido")

    thread = _server_thread
    if thread is not None and thread is not threading.current_thread():
        join_fn = getattr(thread, "join", None)
        if callable(join_fn):
            join_fn(timeout=_remaining())

    try:
        custom_mgr = get_custom_m3u_manager()
        stop_fn = getattr(custom_mgr, "stop", None)
        if callable(stop_fn):
            stop_fn()
        wait_fn = getattr(custom_mgr, "wait_for_idle", None)
        if callable(wait_fn):
            wait_fn(min(0.4, _remaining()))
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso deteniendo custom_m3u: {type(exc).__name__}")

    try:
        close_http_pools()
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Error cerrando pools HTTP: {type(exc).__name__}")

    if getattr(FlowProxyHandler, "disney_resolver", None) is not None:
        try:
            FlowProxyHandler.close_disney_resolver()
        except Exception as exc:
            log_warn(f"Error cerrando resolver Disney: {type(exc).__name__}")

    if getattr(FlowProxyHandler, "dgo_resolver", None) is not None:
        try:
            FlowProxyHandler.close_dgo_resolver()
        except Exception as exc:
            log_warn(f"Error cerrando resolver DGO: {type(exc).__name__}")

    if getattr(FlowProxyHandler, "magma_resolver", None) is not None:
        try:
            FlowProxyHandler.close_magma_resolver()
        except Exception as exc:
            log_warn(f"Error cerrando resolver Magma: {type(exc).__name__}")

    _clear_m3u_cache()
    _clear_epg_gzip_cache()
    FlowProxyHandler.reset_resolver()

    clear_active_port()


def _ensure_dependencies_and_settings(actual_port: int) -> ProvisionResult:
    """Enable optional binary add-ons and provision 'Flow IPTV' without touching CPVRManager init."""
    if not IN_KODI:
        return ProvisionResult(False, None, False, skipped_reason="not_in_kodi")
    try:
        if is_addon_installed("inputstream.adaptive"):
            set_addon_enabled("inputstream.adaptive", True)
        if not _is_bool_setting("auto_config_pvr", True):
            return ProvisionResult(False, None, False, skipped_reason="auto_config_disabled")
        if not is_addon_installed("pvr.iptvsimple"):
            return ProvisionResult(False, None, False, skipped_reason="pvr_missing")

        enable_epg = _is_bool_setting("enable_epg", True)
        raw_mins = get_addon_setting("pvr_m3u_refresh_mins", "120").strip()
        refresh_mins = int(raw_mins) if raw_mins.isdigit() else 120
        result = provision_pvr(
            int(actual_port),
            enable_epg=enable_epg,
            disney_auto_refresh=disney_active(),
            refresh_interval_mins=max(30, min(720, refresh_mins)),
        )
        if not ensure_pvr_iptvsimple_enabled():
            return ProvisionResult(False, None, False, skipped_reason="pvr_missing")
        if result.instance_file:
            log_info(
                f"PVR '{result.instance_file}' verificado "
                f"(created={result.created}, changed={result.changed}, port={actual_port})"
            )
        return result
    except Exception as exc:
        log_warn(f"Aviso configurando componentes PVR de Kodi: {exc}")
        return ProvisionResult(False, None, False, skipped_reason="exception")


def _warmup() -> None:
    """Pre-load external ClearKey vault, Flow catalog, Magma channels and DRM/EPG without blocking boot."""
    if _aborted():
        return
    try:
        from resources.lib.flow_epg import get_epg_provider
        from resources.lib.flow_keys import get_default_vault

        profile = get_device_profile()
        vault = get_default_vault()
        if _aborted():
            return
        resolver = FlowProxyHandler.get_resolver()
        mappings = getattr(resolver, "_slug_mappings", {}) or {}
        channels = [
            (slug, meta)
            for slug, meta in mappings.items()
            if not slug.startswith("clear:") and isinstance(meta, dict)
        ]
        total_channels = len(channels)
        with_logo = sum(
            1
            for _, meta in channels
            if isinstance(meta.get("tvg_logo"), str) and meta["tvg_logo"].startswith("https://")
        )
        if _aborted():
            return
        try:
            custom_mgr = get_custom_m3u_manager()
            set_slot_cb = getattr(custom_mgr, "set_on_slot_updated", None)
            if callable(set_slot_cb):
                set_slot_cb(_on_custom_m3u_slot_updated)
        except Exception as exc:  # noqa: BLE001
            log_warn(f"Aviso registrando callback custom_m3u: {type(exc).__name__}")
        vault_keys = vault.load()
        _refresh_drm_capabilities_cache(vault_keys=vault_keys)
        if not _aborted():
            try:
                epg_provider = get_epg_provider()
                set_epg_cb = getattr(epg_provider, "set_on_first_epg_ready", None)
                if callable(set_epg_cb):
                    set_epg_cb(_on_first_epg_ready)
                epg_provider._maybe_sanitize_existing_epg_once()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Aviso sanitizando EPG en warmup: {type(exc).__name__}")
        magma_count = 0
        if _is_bool_setting("magma_enabled", True) and not _aborted():
            magma = FlowProxyHandler.get_magma_resolver()
            magma_count = len(magma.get_channels())
        profile_label = (
            f"{profile.tier}/{profile.subprofile}"
            if getattr(profile, "subprofile", None)
            else profile.tier
        )
        log_info(
            f"Warmup FlowProxy {ADDON_VERSION} [perfil={profile_label}]: "
            f"{total_channels} canales Flow + {magma_count} Magma "
            f"({with_logo} con logo Flow), {vault_keys} claves cargadas"
        )
        try:
            if not _aborted() and disney_active(force=True):
                log_info("Warmup Disney+: habilitado con sesión local (sin consultas de red)")
        except Exception:
            pass
        if time.time() < 1700000000:
            log_warn("Reloj del dispositivo desfasado (anterior a 2023): se usará la fecha de la CDN")
    except Exception as exc:
        log_warn(f"Aviso en warmup de FlowProxy: {exc}")


def main() -> None:
    """Main FlowProxy service entrypoint."""
    if IN_KODI and should_wait_for_selector():
        selected_mode = wait_for_selected_mode(30.0)
        if selected_mode and selected_mode != "flow":
            log_info(
                f"Selector legado eligió modo '{selected_mode}' (!= 'flow'); "
                "saliendo sin iniciar servidor HTTP."
            )
            sys.exit(0)
        if not selected_mode:
            log_warn(
                "Timeout esperando tvstack.selected_mode; "
                "arrancando FlowProxy normalmente como fallback seguro."
            )

    global _server_thread
    _stop_event.clear()
    set_abort_event(_stop_event)
    try:
        custom_mgr = get_custom_m3u_manager()
        set_slot_cb = getattr(custom_mgr, "set_on_slot_updated", None)
        if callable(set_slot_cb):
            set_slot_cb(_on_custom_m3u_slot_updated)
    except Exception as exc:  # noqa: BLE001
        log_warn(f"Aviso registrando callback custom_m3u: {type(exc).__name__}")
    FlowProxyHandler.set_is_playing_fn(get_cached_is_playing)
    preferred_port = get_configured_port()
    server_ready = threading.Event()
    server_thread = threading.Thread(
        target=run_server,
        args=(preferred_port, server_ready),
        name="flowproxy-http",
        daemon=True,
    )
    _server_thread = server_thread
    # Bind FIRST (instant, <0.5 s); heavy warmup runs afterwards in background and
    # snapshots from prewarm_store are served on first request while it runs.
    server_thread.start()
    server_ready.wait(timeout=5.0)

    threading.Thread(target=_warmup, name="flowproxy-warmup", daemon=True).start()

    if IN_KODI and xbmc is not None:
        monitor = _create_service_monitor()
        fs_guard = PvrFullscreenGuard()
        _fs_player = create_kodi_player_hook(fs_guard)
        prov_res = _ensure_dependencies_and_settings(_bound_port)
        if hasattr(xbmc, "executeJSONRPC") and not _aborted(monitor):
            threading.Thread(
                target=_repair_cold_start_pvr,
                kwargs={
                    "provision_changed": prov_res.reload_needed,
                    "provision_created": prov_res.created,
                    "monitor": monitor,
                    "server": _current_httpd,
                },
                name="flowproxy-pvr-repair",
                daemon=True,
            ).start()
        last_wall = time.time()
        last_mono = time.monotonic()
        next_disney_check = last_mono + DISNEY_CATALOG_POLL_INTERVAL
        next_disney_pull = last_mono + 5.0
        next_flow_keepalive = last_mono + 30.0
        next_flow_vault_sync = last_mono + FLOW_VAULT_MAINTENANCE_POLL_INTERVAL
        next_dgo_maint = last_mono + 15.0
        try:
            while not _aborted(monitor):
                wait_sec = 0.5 if fs_guard.has_pending() else 2
                if monitor.waitForAbort(wait_sec):
                    break
                if _aborted(monitor):
                    break
                _sample_kodi_playing()
                now_wall = time.time()
                now_mono = time.monotonic()
                if (now_wall - last_wall) - (now_mono - last_mono) > 60.0:
                    _invalidate_caches_after_suspend(now_mono)
                    next_disney_check = now_mono
                    next_disney_pull = now_mono
                    next_flow_keepalive = now_mono
                    next_flow_vault_sync = now_mono
                    next_dgo_maint = now_mono
                last_wall = now_wall
                last_mono = now_mono
                fs_guard.tick(now_mono)
                _watchdog_tick(now_mono)
                next_disney_check = _tick_disney_catalog_refresh(
                    now_mono, next_disney_check
                )
                next_disney_pull = _tick_disney_snapshot_pull(
                    now_mono, next_disney_pull
                )
                next_flow_keepalive = _tick_flow_keepalive(
                    now_mono, next_flow_keepalive
                )
                next_flow_vault_sync = _tick_flow_vault_maintenance(
                    now_mono, next_flow_vault_sync
                )
                next_dgo_maint = _tick_dgo_maintenance(
                    now_mono, next_dgo_maint
                )
        finally:
            _fs_player = None
            _stop_event.set()
            try:
                shutdown_server()
            except Exception as exc:
                log_error(f"Error cerrando servidor: {exc}")
            log_info("Servicio FlowProxy finalizado")
    else:
        print(f"[IPTV FlowProxy] Standalone activo en http://127.0.0.1:{_bound_port} (Ctrl+C para salir)...")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            shutdown_server()
            sys.exit(0)


if __name__ == "__main__":
    main()
