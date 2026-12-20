"""Kodi JSON-RPC helpers and anti-SIGABRT PVR lifecycle guards."""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Dict, Optional, Tuple

try:
    from . import fs_utils
except ImportError:
    from resources.lib import fs_utils

try:
    import xbmc  # type: ignore[import-not-found]
    IN_KODI = True
except ImportError:
    xbmc = None  # type: ignore[assignment]
    IN_KODI = False

_LOG = logging.getLogger("flowproxy.kodi_rpc")
_LOCAL_LOCK = threading.Lock()
_ABORT_EVENT: Optional[threading.Event] = None

# Fail-closed PVR reload coordination shared with Xuper via
# special://profile/addon_data/pvr.iptvsimple/.pvr_reload.lock + .pvr_reload.stamp.
PVR_RELOAD_LOCK_TIMEOUT = 15.0
PVR_RELOAD_STAMP_COOLDOWN = 20.0
# Own-process stamp is not "another reload": keeps back-to-back restore/failure
# tests meaningful while cross-process stamps are honoured normally.
_LAST_LOCAL_RELOAD_STAMP: float = 0.0


def set_abort_event(event: Optional[threading.Event]) -> None:
    """Registra el evento de parada del servicio para abortar esperas rápido."""
    global _ABORT_EVENT
    _ABORT_EVENT = event


def _abort_requested(monitor: Any = None) -> bool:
    """True si el servicio o Kodi pidieron apagado."""
    if _ABORT_EVENT is not None:
        try:
            if _ABORT_EVENT.is_set():
                return True
        except Exception:
            pass
    if monitor is not None:
        try:
            if monitor.abortRequested():
                return True
        except Exception:
            pass
    return False


def _abortable_sleep(seconds: float, monitor: Any = None, step: float = 0.1) -> bool:
    """Duerme en tramos cortos; devuelve True si se pidió abortar."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while True:
        if _abort_requested(monitor):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if monitor is not None:
            wait_fn = getattr(monitor, "waitForAbort", None)
            if callable(wait_fn):
                if wait_fn(min(step, remaining)):
                    return True
                continue
        time.sleep(min(step, remaining))


def is_in_kodi() -> bool:
    return IN_KODI


def execute_rpc(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not IN_KODI or xbmc is None or not hasattr(xbmc, "executeJSONRPC"):
        return {}
    payload: Dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": int(time.time() * 1000) % 100000 or 1,
        "method": method,
    }
    if params is not None:
        payload["params"] = params
    try:
        raw = xbmc.executeJSONRPC(json.dumps(payload))
        result = json.loads(raw)
        return result if isinstance(result, dict) else {}
    except Exception as exc:
        _LOG.warning("JSON-RPC %s failed: %s", method, exc)
        return {}


def is_addon_installed(addon_id: str) -> bool:
    result = execute_rpc("Addons.GetAddonDetails", {"addonid": addon_id, "properties": ["enabled"]})
    return bool((result.get("result") or {}).get("addon")) and "error" not in result


def is_addon_enabled(addon_id: str) -> bool:
    result = execute_rpc("Addons.GetAddonDetails", {"addonid": addon_id, "properties": ["enabled"]})
    return bool(((result.get("result") or {}).get("addon") or {}).get("enabled", False))


def set_addon_enabled(addon_id: str, enabled: bool) -> bool:
    result = execute_rpc("Addons.SetAddonEnabled", {"addonid": addon_id, "enabled": bool(enabled)})
    return result.get("result") == "OK"


def ensure_pvr_iptvsimple_enabled() -> bool:
    """Enable inputstream.adaptive and pvr.iptvsimple if installed; NEVER disables them."""
    if not IN_KODI or not is_addon_installed("pvr.iptvsimple"):
        return False
    if is_addon_installed("inputstream.adaptive") and not is_addon_enabled("inputstream.adaptive"):
        set_addon_enabled("inputstream.adaptive", True)
    if is_addon_enabled("pvr.iptvsimple"):
        return True
    return set_addon_enabled("pvr.iptvsimple", True)


def is_player_active() -> bool:
    res = execute_rpc("Player.GetActivePlayers")
    return bool(res.get("result"))


def pvr_settle_snapshot(monitor: Any = None) -> Optional[Tuple[bool, int]]:
    """Return (True, channel_count) once CPVRManager reports available=True, else None."""
    if not IN_KODI:
        return None
    if _abort_requested(monitor):
        return None
    try:
        props = execute_rpc("PVR.GetProperties", {"properties": ["available"]})
        if "error" in props or not bool((props.get("result") or {}).get("available", False)):
            return None
        resp = execute_rpc("PVR.GetChannels", {"channelgroupid": "alltv", "limits": {"start": 0, "end": 50}})
        if "error" in resp:
            return None
        channels = (resp.get("result") or {}).get("channels") or []
        return (True, len(channels))
    except Exception:
        return None


def wait_for_pvr_settle(
    monitor: Any = None,
    timeout: float = 75.0,
    min_populated_channels: int = 50,
    poll_seconds: float = 1.0,
    stable_required: int = 5,
) -> Optional[Tuple[bool, int]]:
    """Wait until CPVRManager is initialized and channel count stabilizes."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    prev_count: Optional[int] = None
    stable_samples = 0
    last_snapshot: Optional[Tuple[bool, int]] = None

    while time.monotonic() < deadline:
        if _abort_requested(monitor):
            return None
        snap = pvr_settle_snapshot(monitor)
        if snap is not None:
            last_snapshot = snap
            _, count = snap
            if count >= int(min_populated_channels):
                return snap
            if prev_count == count:
                stable_samples += 1
            else:
                prev_count = count
                stable_samples = 1
            if stable_samples >= max(1, int(stable_required)):
                return snap

        wait_fn = getattr(monitor, "waitForAbort", None) if monitor is not None else None
        if callable(wait_fn):
            if wait_fn(max(0.05, float(poll_seconds))):
                return None
        elif IN_KODI and xbmc is not None:
            xbmc.sleep(int(max(50.0, float(poll_seconds) * 1000.0)))
        else:
            time.sleep(max(0.01, float(poll_seconds)))

    return last_snapshot


def _read_reload_stamp(stamp_path) -> Optional[float]:
    try:
        return float(stamp_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _recent_reload_stamp(stamp_path) -> bool:
    """True when *another* process reloaded successfully within the cooldown."""
    stamp = _read_reload_stamp(stamp_path)
    if stamp is None or stamp <= 0.0:
        return False
    if _LAST_LOCAL_RELOAD_STAMP and abs(stamp - _LAST_LOCAL_RELOAD_STAMP) < 0.01:
        return False  # written by this process, not "another reload"
    age = time.time() - stamp
    # Ignore absurd future stamps (clock skew) instead of suppressing forever.
    return -300.0 < age < PVR_RELOAD_STAMP_COOLDOWN


def _write_reload_stamp(stamp_path) -> None:
    global _LAST_LOCAL_RELOAD_STAMP
    payload = f"{time.time():.6f}"
    try:
        fs_utils.atomic_write_text(stamp_path, payload, fsync=False)
        _LAST_LOCAL_RELOAD_STAMP = float(payload)
    except Exception as exc:  # noqa: BLE001 - stamp is advisory only
        _LOG.warning("No se pudo escribir .pvr_reload.stamp: %s", exc)


def reload_iptv_simple(
    monitor: Any = None,
    require_settled: bool = True,
    info: Optional[Dict[str, Any]] = None,
) -> bool:
    """Safely reload pvr.iptvsimple with interprocess lock and active-playback guard.

    Fail-closed: if the shared lock cannot be acquired or another instance
    (Xuper TV) reloaded moments ago, the add-on is left untouched.  ``info``
    may be provided to receive the machine-readable ``outcome``.
    """

    def _result(ok: bool, outcome: str) -> bool:
        if info is not None:
            try:
                info["outcome"] = outcome
            except Exception:
                pass
        return ok

    if _abort_requested(monitor):
        return _result(False, "aborted")
    if not IN_KODI:
        return _result(False, "not_in_kodi")
    if is_player_active():
        return _result(False, "player_active")
    if not is_addon_installed("pvr.iptvsimple"):
        return _result(False, "pvr_missing")
    if require_settled and monitor is not None:
        if wait_for_pvr_settle(monitor) is None:
            return _result(False, "settle_timeout")

    lock_path = fs_utils.get_kodi_userdata_dir() / "addon_data" / "pvr.iptvsimple" / ".pvr_reload.lock"
    stamp_path = lock_path.parent / ".pvr_reload.stamp"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCAL_LOCK:
        handle = open(str(lock_path), "a+b")
        locked_win = False
        locked_posix = False
        lock_supported = False
        disabled = False
        try:
            try:
                import fcntl

                lock_supported = True
                deadline = time.monotonic() + max(0.0, float(PVR_RELOAD_LOCK_TIMEOUT))
                while True:
                    try:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked_posix = True
                        break
                    except OSError:
                        if _abort_requested(monitor) or time.monotonic() >= deadline:
                            break
                        time.sleep(0.05)
            except ImportError:
                try:
                    import msvcrt

                    lock_supported = True
                    deadline = time.monotonic() + max(0.0, float(PVR_RELOAD_LOCK_TIMEOUT))
                    while not _abort_requested(monitor) and time.monotonic() < deadline:
                        try:
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                            locked_win = True
                            break
                        except OSError:
                            time.sleep(0.1)
                except ImportError:
                    pass

            if _abort_requested(monitor):
                return _result(False, "aborted")
            if lock_supported and not (locked_posix or locked_win):
                _LOG.warning(
                    "No se pudo adquirir .pvr_reload.lock en el tiempo límite; "
                    "se cancela la recarga (fail-closed)"
                )
                return _result(False, "lock_timeout")
            if _recent_reload_stamp(stamp_path):
                _LOG.info("Recarga PVR reciente de otra instancia; se omite el toggle")
                return _result(False, "recent_peer_reload")
            if is_player_active():
                return _result(False, "player_active")
            if not set_addon_enabled("pvr.iptvsimple", False):
                return _result(False, "disable_failed")
            disabled = True
            if _abortable_sleep(2.5, monitor):
                return _result(False, "aborted")
            if is_addon_enabled("pvr.iptvsimple"):
                _LOG.warning("pvr.iptvsimple did not confirm disabled state; aborting reload")
                return _result(False, "disable_unconfirmed")
            if _abortable_sleep(1.0, monitor):
                return _result(False, "aborted")
            ok = set_addon_enabled("pvr.iptvsimple", True)
            if ok:
                disabled = False
                _write_reload_stamp(stamp_path)
                return _result(True, "ok")
            return _result(False, "reenable_failed")
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("Error recargando pvr.iptvsimple: %s", exc)
            return _result(False, "error")
        finally:
            # Si el reload falló antes de terminar y Kodi NO se está apagando,
            # restaurar PVR habilitado; en shutdown omitir para evitar SIGABRT en CPVRManager.
            if disabled and not _abort_requested(monitor):
                try:
                    if set_addon_enabled("pvr.iptvsimple", True):
                        disabled = False
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning("No se pudo restaurar pvr.iptvsimple: %s", exc)
            if locked_posix:
                try:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except (ImportError, OSError):
                    pass
            if locked_win:
                try:
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except (ImportError, OSError):
                    pass
            handle.close()

