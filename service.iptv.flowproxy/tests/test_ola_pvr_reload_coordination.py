# -*- coding: utf-8 -*-
"""Regresión Ola PVR: lock fail-closed, stamp compartido y arranque sin toggles.

100% offline, sin Kodi real ni secretos.
"""

from __future__ import annotations

from types import SimpleNamespace
import threading
import time

import pytest

import service
from resources.lib import fs_utils, kodi_rpc


def _pvr_env(tmp_path, monkeypatch):
    monkeypatch.setattr(fs_utils, "get_kodi_userdata_dir", lambda: tmp_path)
    monkeypatch.setattr(kodi_rpc, "IN_KODI", True)
    monkeypatch.setattr(kodi_rpc, "is_addon_installed", lambda aid: aid == "pvr.iptvsimple")
    monkeypatch.setattr(kodi_rpc, "is_player_active", lambda: False)
    monkeypatch.setattr(kodi_rpc, "_abortable_sleep", lambda *args, **kwargs: False)
    monkeypatch.setattr(kodi_rpc, "_LAST_LOCAL_RELOAD_STAMP", 0.0)
    kodi_rpc.set_abort_event(None)
    return tmp_path / "addon_data" / "pvr.iptvsimple"


def test_flow_pvr_reload_lock_timeout_fails_closed(tmp_path, monkeypatch):
    fcntl = pytest.importorskip("fcntl")
    pvr_dir = _pvr_env(tmp_path, monkeypatch)
    pvr_dir.mkdir(parents=True, exist_ok=True)
    lock_path = pvr_dir / ".pvr_reload.lock"

    holder = open(str(lock_path), "a+b")
    fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    calls = []
    monkeypatch.setattr(
        kodi_rpc, "set_addon_enabled", lambda aid, en: calls.append((aid, en)) or True
    )
    monkeypatch.setattr(kodi_rpc, "PVR_RELOAD_LOCK_TIMEOUT", 0.15)
    info = {}
    try:
        assert kodi_rpc.reload_iptv_simple(info=info) is False
        assert info["outcome"] == "lock_timeout"
        assert calls == []  # nunca toglea pvr.iptvsimple sin lock
    finally:
        fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
        holder.close()


def test_flow_pvr_reload_stamp_suppresses_recent_peer_and_writes_own_stamp(tmp_path, monkeypatch):
    pvr_dir = _pvr_env(tmp_path, monkeypatch)
    pvr_dir.mkdir(parents=True, exist_ok=True)
    stamp_path = pvr_dir / ".pvr_reload.stamp"
    calls = []
    state = {"pvr.iptvsimple": True}

    def fake_set(aid, enabled):
        calls.append((aid, enabled))
        state[aid] = enabled
        return True

    monkeypatch.setattr(kodi_rpc, "set_addon_enabled", fake_set)
    monkeypatch.setattr(kodi_rpc, "is_addon_enabled", lambda aid: state.get(aid, False))

    # Otra instancia (Xuper) recargó hace instantes: no tocar el add-on.
    stamp_path.write_text(f"{time.time():.6f}", encoding="utf-8")
    info = {}
    assert kodi_rpc.reload_iptv_simple(info=info) is False
    assert info["outcome"] == "recent_peer_reload"
    assert calls == []

    # Stamp viejo: se permite recargar y se escribe el stamp propio.
    stamp_path.write_text(
        f"{time.time() - (kodi_rpc.PVR_RELOAD_STAMP_COOLDOWN + 5.0):.6f}",
        encoding="utf-8",
    )
    info = {}
    assert kodi_rpc.reload_iptv_simple(info=info) is True
    assert info["outcome"] == "ok"
    assert calls[:2] == [("pvr.iptvsimple", False), ("pvr.iptvsimple", True)]
    assert float(stamp_path.read_text(encoding="utf-8").strip()) > time.time() - 5.0

    # El stamp propio no bloquea llamadas inmediatas del mismo proceso.
    calls.clear()
    info = {}
    assert kodi_rpc.reload_iptv_simple(info=info) is True
    assert info["outcome"] == "ok"
    assert calls == [("pvr.iptvsimple", False), ("pvr.iptvsimple", True)]

    # Un stamp distinto y reciente (otra instancia) vuelve a suprimir.
    calls.clear()
    stamp_path.write_text(f"{kodi_rpc._LAST_LOCAL_RELOAD_STAMP + 5.0:.6f}", encoding="utf-8")
    info = {}
    assert kodi_rpc.reload_iptv_simple(info=info) is False
    assert info["outcome"] == "recent_peer_reload"
    assert calls == []


def _patch_service_startup(monkeypatch, settle_result):
    reloaded = []

    class _FakeMonitor:
        def abortRequested(self):  # noqa: N802
            return False

        def waitForAbort(self, timeout=0):  # noqa: N802
            return False

    monkeypatch.setattr(service, "IN_KODI", True)
    monkeypatch.setattr(service, "xbmc", SimpleNamespace(Monitor=_FakeMonitor, executeJSONRPC=lambda p: "{}"))
    monkeypatch.setattr(service, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service, "is_player_active", lambda: False)
    monkeypatch.setattr(service, "is_addon_installed", lambda addon_id: True)
    monkeypatch.setattr(service, "wait_for_pvr_settle", lambda *a, **kw: settle_result)
    monkeypatch.setattr(
        service, "reload_iptv_simple", lambda **kw: reloaded.append(kw) or True
    )
    monkeypatch.setattr(service, "PVR_PLAYLIST_GRACE_SECONDS", 0.0)
    monkeypatch.setattr(service, "_stop_event", threading.Event())
    monkeypatch.setattr(service, "_first_epg_retry_pending", False)
    monkeypatch.setattr(service, "_current_httpd", None)
    return reloaded, _FakeMonitor


def test_flow_repair_cold_start_skips_reload_when_own_playlist_requested(monkeypatch):
    reloaded, monitor_cls = _patch_service_startup(monkeypatch, (True, 720))
    server = SimpleNamespace(playlist_request_count=1)

    service._repair_cold_start_pvr(
        provision_changed=True,
        provision_created=True,
        monitor=monitor_cls(),
        server=server,
    )
    service._repair_cold_start_pvr(
        provision_changed=False,
        provision_created=False,
        monitor=monitor_cls(),
        server=server,
    )
    assert reloaded == []


def test_flow_repair_cold_start_waits_grace_then_reloads_if_playlist_never_requested(monkeypatch):
    reloaded, monitor_cls = _patch_service_startup(monkeypatch, (True, 720))
    server = SimpleNamespace(playlist_request_count=0)

    service._repair_cold_start_pvr(
        provision_changed=True,
        provision_created=False,
        monitor=monitor_cls(),
        server=server,
    )
    assert len(reloaded) == 1
    assert reloaded[0]["require_settled"] is False

    # Si la playlist llega durante la gracia, se omite el toggle.
    reloaded.clear()
    server_zero = SimpleNamespace(playlist_request_count=0)

    def _arrive(server_arg, monitor, grace):
        server_arg.playlist_request_count = 1
        return True

    monkeypatch.setattr(service, "_wait_for_playlist_request", _arrive)
    service._repair_cold_start_pvr(
        provision_changed=True,
        provision_created=False,
        monitor=monitor_cls(),
        server=server_zero,
    )
    assert reloaded == []


def test_flow_first_epg_ready_skips_early_toggle_and_peer_cooldown_retries(monkeypatch):
    reloaded, _ = _patch_service_startup(monkeypatch, (True, 720))
    scheduled = []
    monkeypatch.setattr(
        service, "_schedule_first_epg_retries", lambda: scheduled.append(1)
    )
    monkeypatch.setattr(
        service,
        "reload_iptv_simple",
        lambda **kw: (kw["info"].__setitem__("outcome", "recent_peer_reload"), False)[1],
    )

    # Otra instancia recargó: se considera resuelto y no se programan reintentos.
    assert service._on_first_epg_ready() is True
    assert scheduled == []

    # PVR todavía no pidió la playlist Flow: no se toglea en pleno arranque.
    called = {"reload": 0}

    def _must_not_reload(**kw):
        called["reload"] += 1
        return True

    monkeypatch.setattr(service, "reload_iptv_simple", _must_not_reload)
    monkeypatch.setattr(service, "_current_httpd", SimpleNamespace(playlist_request_count=0))
    assert service._on_first_epg_ready() is True
    assert called["reload"] == 0
    assert scheduled == []

    # Fallo real sin outcome de cooldown: conserva reintentos 30/60/120 s.
    monkeypatch.setattr(service, "_current_httpd", None)
    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kw: False)
    assert service._on_first_epg_ready() is False
    assert scheduled == [1]

    # Éxito normal: sin reintentos.
    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kw: True)
    assert service._on_first_epg_ready() is True
    assert scheduled == [1]


def test_flow_first_epg_retry_worker_stops_on_recent_peer_reload(monkeypatch):
    calls = []

    def _fake_reload(**kw):
        calls.append(1)
        kw["info"]["outcome"] = "recent_peer_reload"
        return False

    _patch_service_startup(monkeypatch, (True, 720))
    monkeypatch.setattr(service, "reload_iptv_simple", _fake_reload)
    monkeypatch.setattr(service, "FIRST_EPG_RETRY_DELAYS", (0.0, 0.0, 0.0))

    service._schedule_first_epg_retries()
    deadline = time.monotonic() + 2.0
    while service._first_epg_retry_pending and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service._first_epg_retry_pending is False
    assert calls == [1]
