"""Background service entrypoint for Kodi: service.iptv.flowproxy v2.0.0 Universal."""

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

from resources.lib.device_profile import get_device_profile
from resources.lib.http_server import (
    FlowProxyHandler,
    ThreadedHTTPServer,
    close_http_pools,
    create_flow_server,
    disney_active,
)
from resources.lib.kodi_rpc import (
    ensure_pvr_iptvsimple_enabled,
    is_addon_installed,
    is_player_active,
    reload_iptv_simple,
    set_addon_enabled,
    wait_for_pvr_settle,
)
from resources.lib.pvr_provision import ProvisionResult, provision_pvr
from resources.lib.utils import (
    clear_active_port,
    get_addon_setting,
    log_error,
    log_info,
    log_warn,
    publish_active_port,
)

ADDON_ID = "service.iptv.flowproxy"
ADDON_VERSION = "2.0.0"
DEFAULT_PORT = 18080
DISNEY_CATALOG_POLL_INTERVAL = 60.0

_current_httpd: Optional[ThreadedHTTPServer] = None
_bound_port: int = DEFAULT_PORT
_PVR_REPAIR_LOCK = threading.Lock()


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


def _repair_cold_start_pvr(
    provision_changed: bool = False,
    timeout: float = 75.0,
    poll_interval: float = 1.0,
    empty_confirm_samples: int = 5,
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

    try:
        monitor = xbmc.Monitor()
    except Exception:
        return

    with _PVR_REPAIR_LOCK:
        settled = wait_for_pvr_settle(
            monitor,
            timeout=max(1.0, float(timeout)),
            min_populated_channels=50,
            poll_seconds=max(0.05, float(poll_interval)),
            stable_required=max(1, int(empty_confirm_samples)),
        )
        if settled is None or monitor.abortRequested():
            return
        if should_wait_for_selector() and _active_tvstack_mode() in ("xuper", "gateway"):
            return
        if is_player_active():
            return
        _, channel_count = settled
        # Only reload if PVR is empty OR our instance XML changed on disk during this boot.
        if channel_count >= 50 and not provision_changed:
            return
        log_info(
            f"PVR asentado (channels={channel_count}, changed={provision_changed}); "
            "ejecutando recarga segura única de pvr.iptvsimple"
        )
        reload_iptv_simple(monitor=None, require_settled=False)


def run_server(port: int, ready_event: Optional[threading.Event] = None) -> None:
    """Start local FlowProxy HTTP server with dynamic fallback if preferred port is busy."""
    global _current_httpd, _bound_port
    _current_httpd, actual_port = create_flow_server(port)
    _bound_port = int(actual_port)
    try:
        profile = get_device_profile()
        publish_active_port(_bound_port, tier=profile.tier)
    except Exception:
        try:
            publish_active_port(_bound_port, tier="auto")
        except Exception:
            pass
    log_info(f"Servidor HTTP iniciado en http://127.0.0.1:{_bound_port}")
    if ready_event is not None:
        ready_event.set()
    _current_httpd.serve_forever()


def shutdown_server() -> None:
    """Cleanly stop HTTP server, close active sockets, and close upstream HTTP pools."""
    global _current_httpd
    if _current_httpd is not None:
        try:
            _current_httpd.shutdown()
            _current_httpd.server_close()
        except Exception as exc:
            log_warn(f"Aviso deteniendo servidor HTTP: {type(exc).__name__}")
        finally:
            _current_httpd = None
        log_info("Servidor HTTP FlowProxy detenido")

    if getattr(FlowProxyHandler, "disney_resolver", None) is not None:
        try:
            FlowProxyHandler.close_disney_resolver()
        except Exception as exc:
            log_warn(f"Error cerrando resolver Disney: {type(exc).__name__}")

    try:
        close_http_pools()
    except Exception as exc:
        log_warn(f"Error cerrando pools HTTP: {type(exc).__name__}")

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
        if not ensure_pvr_iptvsimple_enabled():
            return ProvisionResult(False, None, False, skipped_reason="pvr_missing")

        enable_epg = _is_bool_setting("enable_epg", True)
        raw_mins = get_addon_setting("pvr_m3u_refresh_mins", "15").strip()
        refresh_mins = int(raw_mins) if raw_mins.isdigit() else 15
        result = provision_pvr(
            int(actual_port),
            enable_epg=enable_epg,
            disney_auto_refresh=disney_active(),
            refresh_interval_mins=max(5, refresh_mins),
        )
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
    """Pre-load external ClearKey vault, Flow catalog and Magma channels without network calls."""
    try:
        from resources.lib.flow_keys import get_default_vault

        profile = get_device_profile()
        vault = get_default_vault()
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
        vault_keys = vault.load()
        magma_count = 0
        if _is_bool_setting("magma_enabled", True):
            magma = FlowProxyHandler.get_magma_resolver()
            magma_count = len(magma.get_channels())
        log_info(
            f"Warmup FlowProxy {ADDON_VERSION} [perfil={profile.tier}]: "
            f"{total_channels} canales Flow + {magma_count} Magma "
            f"({with_logo} con logo Flow), {vault_keys} claves cargadas"
        )
        try:
            if disney_active(force=True):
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

    preferred_port = get_configured_port()
    server_ready = threading.Event()
    server_thread = threading.Thread(
        target=run_server,
        args=(preferred_port, server_ready),
        name="flowproxy-http",
        daemon=True,
    )
    server_thread.start()
    server_ready.wait(timeout=5.0)

    threading.Thread(target=_warmup, name="flowproxy-warmup", daemon=True).start()

    if IN_KODI and xbmc is not None:
        prov_res = _ensure_dependencies_and_settings(_bound_port)
        if hasattr(xbmc, "executeJSONRPC"):
            threading.Thread(
                target=_repair_cold_start_pvr,
                kwargs={"provision_changed": prov_res.changed},
                name="flowproxy-pvr-repair",
                daemon=True,
            ).start()
        monitor = xbmc.Monitor()
        next_disney_check = time.monotonic() + DISNEY_CATALOG_POLL_INTERVAL
        try:
            while not monitor.abortRequested():
                if monitor.waitForAbort(2):
                    break
                next_disney_check = _tick_disney_catalog_refresh(
                    time.monotonic(), next_disney_check
                )
        finally:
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
