"""One-shot PVR TV fullscreen handoff recovery guard for Kodi 19-21."""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable, Dict, Optional

try:
    import xbmc  # type: ignore[import-not-found]
    import xbmcgui  # type: ignore[import-not-found]
except ImportError:
    xbmc = None  # type: ignore[assignment]
    xbmcgui = None  # type: ignore[assignment]

try:
    from .utils import log_info as _utils_log_info
except ImportError:
    try:
        from resources.lib.utils import log_info as _utils_log_info
    except ImportError:
        _utils_log_info = None  # type: ignore[assignment]

PVR_TV_PREFIX = "pvr://channels/tv/"
WINDOW_INVALID_ID = 9999
EARLY_AV_WINDOW_SEC = 3.0
LAUNCHER_WINDOW_IDS = frozenset({10000, 10700, 10702, 10703, 10705})
BLOCKING_DIALOGS = (
    "busydialog",
    "busydialognocancel",
    "progressdialog",
    "extendedprogressdialog",
    "okdialog",
    "yesnodialog",
    "selectdialog",
    "contextmenu",
    "favourites",
    "infodialog",
    "playerprocessinfo",
    "addonsettings",
    "pvrguideinfo",
    "pvrchannelguide",
    "pvrchannelmanager",
    "pvrosdchannels",
    "videoosd",
    "shutdownmenu",
    "virtualkeyboard",
    "numericinput",
)
SETTLE_DELAY_SEC = 0.6
MAX_WAIT_SEC = 15.0
SETTING_CACHE_TTL_SEC = 300.0
_SWITCH_SETTING_NAME = "pvrplayback.switchtofullscreenchanneltypes"


def _default_get_cond(condition: str) -> bool:
    if xbmc is None:
        return False
    fn = getattr(xbmc, "getCondVisibility", None)
    if not callable(fn):
        return False
    try:
        return bool(fn(condition))
    except Exception:
        return False


def _default_execute_builtin(command: str) -> None:
    if xbmc is None:
        return
    fn = getattr(xbmc, "executebuiltin", None)
    if callable(fn):
        fn(command)


def _default_get_window_id() -> int:
    if xbmcgui is None:
        return 0
    fn = getattr(xbmcgui, "getCurrentWindowId", None)
    if not callable(fn):
        return 0
    try:
        return int(fn())
    except Exception:
        return 0


def _default_get_dialog_id() -> int:
    if xbmcgui is None:
        return WINDOW_INVALID_ID
    fn = getattr(xbmcgui, "getCurrentWindowDialogId", None)
    if not callable(fn):
        return WINDOW_INVALID_ID
    try:
        return int(fn())
    except Exception:
        return WINDOW_INVALID_ID


def _default_get_info_label(label: str) -> str:
    if xbmc is None:
        return ""
    fn = getattr(xbmc, "getInfoLabel", None)
    if not callable(fn):
        return ""
    try:
        return str(fn(label) or "")
    except Exception:
        return ""


def _default_jsonrpc(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if xbmc is None:
        return {}
    fn = getattr(xbmc, "executeJSONRPC", None)
    if not callable(fn):
        return {}
    payload: Dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
    }
    if params is not None:
        payload["params"] = params
    try:
        raw = fn(json.dumps(payload))
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _default_log(message: str) -> None:
    if callable(_utils_log_info):
        _utils_log_info(message)


class PvrFullscreenGuard:
    """Recovers missed fullscreen transitions when tuning PVR TV from launcher windows."""

    def __init__(
        self,
        get_cond_visibility: Optional[Callable[[str], bool]] = None,
        execute_builtin: Optional[Callable[[str], Any]] = None,
        get_current_window_id: Optional[Callable[[], int]] = None,
        jsonrpc_fn: Optional[Callable[[str, Optional[Dict[str, Any]]], Dict[str, Any]]] = None,
        playing_file_fn: Optional[Callable[[], str]] = None,
        log_fn: Optional[Callable[[str], None]] = None,
        get_current_dialog_id: Optional[Callable[[], int]] = None,
        get_info_label: Optional[Callable[[str], str]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._armed: bool = False
        self._seq: int = 0
        self._pending_file: str = ""
        self._start_window_id: Optional[int] = None
        self._started_mono: float = 0.0
        self._av_started_mono: float = 0.0
        self._early_av_mono: float = 0.0
        self._checked: bool = False
        self._cached_switch_value: Optional[int] = None
        self._cached_switch_mono: float = 0.0

        self._get_cond = get_cond_visibility or _default_get_cond
        self._exec_builtin = execute_builtin or _default_execute_builtin
        self._get_win_id = get_current_window_id or _default_get_window_id
        self._get_dialog_id = get_current_dialog_id or _default_get_dialog_id
        self._get_info_label = get_info_label or _default_get_info_label
        self._jsonrpc = jsonrpc_fn or _default_jsonrpc
        self._playing_file_fn = playing_file_fn
        self._log = log_fn or _default_log

    def _clear_pending_locked(self, *, checked: bool = False) -> None:
        self._armed = False
        self._pending_file = ""
        self._start_window_id = None
        self._started_mono = 0.0
        self._av_started_mono = 0.0
        self._early_av_mono = 0.0
        self._checked = checked

    def on_playback_started(
        self,
        playing_file: str = "",
        window_id: Optional[int] = None,
        now_mono: Optional[float] = None,
    ) -> None:
        """Record pending PVR TV tune (callback-safe, zero Kodi C++/RPC calls)."""
        path = str(playing_file or "").strip()
        win_id: Optional[int] = None
        if window_id is not None:
            try:
                win_id = int(window_id)
            except (TypeError, ValueError):
                win_id = 0
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._seq += 1
            if path and not path.startswith(PVR_TV_PREFIX):
                self._clear_pending_locked()
                return
            if win_id is not None and win_id not in LAUNCHER_WINDOW_IDS:
                self._clear_pending_locked()
                return
            self._armed = True
            self._pending_file = path
            self._start_window_id = win_id
            self._started_mono = now
            if (
                self._early_av_mono > 0.0
                and 0.0 <= (now - self._early_av_mono) <= EARLY_AV_WINDOW_SEC
            ):
                self._av_started_mono = self._early_av_mono
            else:
                self._av_started_mono = 0.0
            self._early_av_mono = 0.0
            self._checked = False

    def on_av_started(self, now_mono: Optional[float] = None) -> None:
        """Record first AV-started timestamp (callback-safe, handles pre-playback AV events)."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if self._armed and not self._checked:
                if self._av_started_mono <= 0.0:
                    self._av_started_mono = now
            else:
                self._early_av_mono = now

    def on_playback_ended(self) -> None:
        """Clear any pending fullscreen check when playback stops/ends/errors."""
        with self._lock:
            self._seq += 1
            self._clear_pending_locked()

    def has_pending(self) -> bool:
        """True when a PVR TV tune is armed and not yet evaluated."""
        with self._lock:
            return self._armed and not self._checked

    def _get_switch_setting(self, now: float) -> int:
        with self._lock:
            if (
                self._cached_switch_value is not None
                and (now - self._cached_switch_mono) < SETTING_CACHE_TTL_SEC
            ):
                return self._cached_switch_value

        val = 3
        try:
            resp = self._jsonrpc(
                "Settings.GetSettingValue",
                {"setting": _SWITCH_SETTING_NAME},
            )
            if isinstance(resp, dict) and "error" not in resp:
                result_obj = resp.get("result")
                if not isinstance(result_obj, dict):
                    result_obj = resp
                if "value" in result_obj:
                    raw = result_obj["value"]
                    if not isinstance(raw, bool):
                        parsed = int(raw)
                        with self._lock:
                            self._cached_switch_value = parsed
                            self._cached_switch_mono = now
                        return parsed
        except Exception:
            pass
        return val

    def _disarm_if_seq(self, seq: int) -> None:
        with self._lock:
            if self._seq == seq:
                self._clear_pending_locked(checked=True)

    def _is_blocking_dialog_active(self) -> bool:
        try:
            if int(self._get_dialog_id()) != WINDOW_INVALID_ID:
                return True
        except Exception:
            pass
        for dialog in BLOCKING_DIALOGS:
            if self._get_cond(f"Window.IsActive({dialog})"):
                return True
        return False

    def _is_pvr_tv_playing(self, pending_file: str) -> bool:
        if not (self._get_cond("Player.HasMedia") and self._get_cond("Player.HasVideo")):
            return False
        if self._get_cond("Pvr.IsPlayingTv"):
            return True
        current_path = ""
        if callable(self._playing_file_fn):
            try:
                current_path = str(self._playing_file_fn() or "").strip()
            except Exception:
                current_path = ""
            if current_path and not current_path.startswith(PVR_TV_PREFIX):
                return False
        info_path = ""
        try:
            info_path = str(self._get_info_label("Player.Filenameandpath") or "").strip()
        except Exception:
            info_path = ""
        if info_path and not info_path.startswith(PVR_TV_PREFIX):
            return False
        return (
            current_path.startswith(PVR_TV_PREFIX)
            or info_path.startswith(PVR_TV_PREFIX)
            or pending_file.startswith(PVR_TV_PREFIX)
        )

    def tick(self, now_mono: Optional[float] = None) -> bool:
        """Evaluate pending PVR fullscreen recovery on the service main thread."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            if not self._armed or self._checked:
                return False
            seq = self._seq
            if (now - self._started_mono) > MAX_WAIT_SEC:
                self._clear_pending_locked()
                return False
            start_window_id = self._start_window_id
            pending_file = self._pending_file
            av_started_mono = self._av_started_mono

        try:
            # Always disarm immediately if fullscreenvideo is active (prevents re-entering
            # fullscreen if the user backs out before SETTLE_DELAY_SEC elapses).
            if self._get_cond("Window.IsActive(fullscreenvideo)"):
                self._disarm_if_seq(seq)
                return False

            # Capture starting window on the service main thread when deferred from callback.
            if start_window_id is None:
                captured_win = int(self._get_win_id())
                if captured_win not in LAUNCHER_WINDOW_IDS:
                    self._disarm_if_seq(seq)
                    return False
                with self._lock:
                    if self._seq != seq or not self._armed or self._checked:
                        return False
                    self._start_window_id = captured_win
                    start_window_id = captured_win
                    av_started_mono = self._av_started_mono

            if (
                av_started_mono <= 0.0
                or (now - av_started_mono) < (SETTLE_DELAY_SEC - 1e-9)
            ):
                return False

            # One-shot: mark checked before running recovery evaluation/action.
            with self._lock:
                if self._seq != seq or not self._armed or self._checked:
                    return False
                self._clear_pending_locked(checked=True)

            if not self._is_pvr_tv_playing(pending_file):
                return False

            if int(self._get_win_id()) != start_window_id:
                return False

            if self._is_blocking_dialog_active():
                return False

            if self._get_switch_setting(now) not in (1, 3):
                return False

            # Re-check immediately before idempotent activation to prevent races.
            if self._get_cond("Window.IsActive(fullscreenvideo)"):
                return False
            if int(self._get_dialog_id()) != WINDOW_INVALID_ID:
                return False
            if int(self._get_win_id()) != start_window_id:
                return False

            self._exec_builtin("ActivateWindow(fullscreenvideo)")
            self._log("PVR fullscreen handoff recovery: ActivateWindow(fullscreenvideo)")
            return True
        except Exception:
            return False


def create_kodi_player_hook(guard: PvrFullscreenGuard) -> Any:
    """Create an xbmc.Player subclass delegating playback lifecycle events to guard."""
    player_base = getattr(xbmc, "Player", None) if xbmc is not None else None
    if player_base is None:
        player_base = object

    class _FlowProxyFullscreenPlayer(player_base):  # type: ignore[valid-type, misc]
        def __init__(self) -> None:
            if player_base is not object:
                super().__init__()

        def onPlayBackStarted(self, *args: Any, **kwargs: Any) -> None:  # noqa: N802
            try:
                guard.on_playback_started()
            except Exception:
                pass

        def onAVStarted(self, *args: Any, **kwargs: Any) -> None:  # noqa: N802
            try:
                guard.on_av_started()
            except Exception:
                pass

        def onPlayBackStopped(self, *args: Any, **kwargs: Any) -> None:  # noqa: N802
            try:
                guard.on_playback_ended()
            except Exception:
                pass

        def onPlayBackEnded(self, *args: Any, **kwargs: Any) -> None:  # noqa: N802
            try:
                guard.on_playback_ended()
            except Exception:
                pass

        def onPlayBackError(self, *args: Any, **kwargs: Any) -> None:  # noqa: N802
            try:
                guard.on_playback_ended()
            except Exception:
                pass

    return _FlowProxyFullscreenPlayer()
