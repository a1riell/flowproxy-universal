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
    if monitor is not None and getattr(monitor, "abortRequested", lambda: False)():
        return None
    try:
        props = execute_rpc("PVR.GetProperties", {"properties": ["available"]})
        if "error" in props or not bool((props.get("result") or {}).get("available", False)):
            return None
        resp = execute_rpc("PVR.GetChannels", {"channelgroupid": "alltv"})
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
        if monitor is not None and getattr(monitor, "abortRequested", lambda: False)():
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


def reload_iptv_simple(monitor: Any = None, require_settled: bool = True) -> bool:
    """Safely reload pvr.iptvsimple with interprocess lock and active-playback guard."""
    if not IN_KODI or is_player_active() or not is_addon_installed("pvr.iptvsimple"):
        return False
    if require_settled and monitor is not None:
        if wait_for_pvr_settle(monitor) is None:
            return False

    lock_path = fs_utils.get_kodi_userdata_dir() / "addon_data" / "pvr.iptvsimple" / ".pvr_reload.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCAL_LOCK:
        handle = open(str(lock_path), "a+b")
        locked_win = False
        try:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except ImportError:
                try:
                    import msvcrt
                    for _ in range(50):
                        try:
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                            locked_win = True
                            break
                        except OSError:
                            time.sleep(0.1)
                except ImportError:
                    pass
            if is_player_active():
                return False
            if not set_addon_enabled("pvr.iptvsimple", False):
                return False
            if xbmc is not None:
                xbmc.sleep(2500)
            else:
                time.sleep(2.5)
            if is_addon_enabled("pvr.iptvsimple"):
                _LOG.warning("pvr.iptvsimple did not confirm disabled state; aborting reload")
                return False
            if xbmc is not None:
                xbmc.sleep(1000)
            else:
                time.sleep(1.0)
            return set_addon_enabled("pvr.iptvsimple", True)
        finally:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                if locked_win:
                    try:
                        import msvcrt
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    except (ImportError, OSError):
                        pass
            handle.close()
