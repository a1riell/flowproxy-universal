"""v2.1.5 tests: Disney+ BAMGrid contract/FPS/Connection:close & PvrFullscreenGuard."""

from __future__ import annotations

import http.client
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

_ADDON_ROOT = Path(__file__).resolve().parents[1]
if str(_ADDON_ROOT) not in sys.path:
    sys.path.insert(0, str(_ADDON_ROOT))

from resources.lib import device_profile, http_server, prewarm_store, pvr_fullscreen_guard
from resources.lib.disney.contract import ChromeWebContract
from resources.lib.disney.resolver import (
    BindingRecord,
    DisneyResolver,
    DisneyStreamResolver,
)
from resources.lib.pvr_fullscreen_guard import (
    BLOCKING_DIALOGS,
    LAUNCHER_WINDOW_IDS,
    MAX_WAIT_SEC,
    PVR_TV_PREFIX,
    SETTING_CACHE_TTL_SEC,
    SETTLE_DELAY_SEC,
    WINDOW_INVALID_ID,
    PvrFullscreenGuard,
    create_kodi_player_hook,
)
from resources.lib.utils import HttpResponse


# ---------------------------------------------------------------------------
# 1. ChromeWebContract.build_playback_payload
# ---------------------------------------------------------------------------

def test_contract_playback_payload_defaults_and_normalization():
    payload = ChromeWebContract.build_playback_payload("res-1")
    attrs = payload["playback"]["attributes"]
    assert attrs["frameRates"] == [60]
    assert attrs["maxSlideDuration"] == "15_MIN"

    p30 = ChromeWebContract.build_playback_payload("res-1", fps=29)
    assert p30["playback"]["attributes"]["frameRates"] == [30]
    p30_exact = ChromeWebContract.build_playback_payload("res-1", fps=30)
    assert p30_exact["playback"]["attributes"]["frameRates"] == [30]
    p60_high = ChromeWebContract.build_playback_payload("res-1", fps=120)
    assert p60_high["playback"]["attributes"]["frameRates"] == [60]

    p_4h = ChromeWebContract.build_playback_payload("res-1", max_slide_duration=" 4_hour ")
    assert p_4h["playback"]["attributes"]["maxSlideDuration"] == "4_HOUR"

    for invalid_dur in ("1_HOUR", "30_MIN", "", "invalid"):
        p_inv = ChromeWebContract.build_playback_payload("res-1", max_slide_duration=invalid_dur)
        assert p_inv["playback"]["attributes"]["maxSlideDuration"] == "15_MIN"


# ---------------------------------------------------------------------------
# 2. device_profile: disney_max_fps & resolve_disney_fps / resolution
# ---------------------------------------------------------------------------

def _hw(**kwargs):
    defaults = dict(
        ram_mib=1024,
        ram_avail_mib=600,
        cma_mib=256,
        spoofed_ram=False,
        arch="armv7",
        bits=32,
        platform="android",
        cpu_count=4,
        soc_hint="TestSoC",
        py_version=(3, 8),
        embedded_linux=False,
    )
    defaults.update(kwargs)
    return device_profile.HardwareInfo(**defaults)


def test_profile_params_default_disney_max_fps_backwards_compat():
    params = device_profile.ProfileParams(
        tier="balanced",
        mode_source="manual",
        prefer_fhd_wl_default=True,
        local_logos_only_default=False,
        disney_default_resolution="720p",
        disney_max_bandwidth_bps=8500000,
        http_server_workers=10,
        logo_max_concurrent=3,
        logo_max_bytes=1024 * 1024,
        disney_upstream_concurrency=2,
        fhd_cache_max_entries=512,
        m3u_cache_max_entries=12,
        flow_pool_max_hosts=16,
        flow_pool_max_per_host=5,
    )
    assert params.disney_max_fps == 60


def test_profiles_disney_specs_and_fps_resolution():
    light = device_profile.get_device_profile("light", hw=_hw())
    light_linux = device_profile.get_device_profile(
        "auto", hw=_hw(platform="linux", embedded_linux=True)
    )
    balanced = device_profile.get_device_profile(
        "balanced", hw=_hw(ram_mib=2048, arch="armv8", bits=64)
    )
    high = device_profile.get_device_profile(
        "high", hw=_hw(ram_mib=8192, arch="x86_64", bits=64, platform="linux")
    )

    assert light.disney_default_resolution == "720p"
    assert light.disney_max_bandwidth_bps == 8_500_000
    assert light.disney_max_fps == 60

    assert light_linux.subprofile == "light_linux"
    assert light_linux.disney_default_resolution == "720p"
    assert light_linux.disney_max_bandwidth_bps == 8_500_000
    assert light_linux.disney_max_fps == 60

    assert balanced.disney_default_resolution == "720p"
    assert balanced.disney_max_bandwidth_bps == 8_500_000
    assert balanced.disney_max_fps == 60

    assert high.disney_default_resolution == "1080p"
    assert high.disney_max_bandwidth_bps == 16_000_000
    assert high.disney_max_fps == 60

    # resolve_disney_resolution
    assert device_profile.resolve_disney_resolution("720p30", light) == ("720p", 5_500_000)
    assert device_profile.resolve_disney_resolution("720p30", light_linux) == ("720p", 5_500_000)
    assert device_profile.resolve_disney_resolution("720p30", high) == ("720p", 5_500_000)
    assert device_profile.resolve_disney_resolution("720p", light) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("720p", light_linux) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("720p", balanced) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("720p", high) == ("720p", 16_000_000)
    assert device_profile.resolve_disney_resolution("1080p", light) == ("1080p", 9_000_000)
    assert device_profile.resolve_disney_resolution("1080p", high) == ("1080p", 16_000_000)
    assert device_profile.resolve_disney_resolution("auto", light) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("auto", light_linux) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("auto", balanced) == ("720p", 8_500_000)
    assert device_profile.resolve_disney_resolution("auto", high) == ("1080p", 16_000_000)

    # resolve_disney_fps
    assert device_profile.resolve_disney_fps("720p30", light) == 30
    assert device_profile.resolve_disney_fps("720p30", light_linux) == 30
    assert device_profile.resolve_disney_fps("720p30", balanced) == 30
    assert device_profile.resolve_disney_fps("720p30", high) == 30
    assert device_profile.resolve_disney_fps("auto", light) == 60
    assert device_profile.resolve_disney_fps("720p", light) == 60
    assert device_profile.resolve_disney_fps("1080p", light) == 60
    assert device_profile.resolve_disney_fps("auto", light_linux) == 60
    assert device_profile.resolve_disney_fps("auto", balanced) == 60
    assert device_profile.resolve_disney_fps("720p", balanced) == 60
    assert device_profile.resolve_disney_fps("1080p", high) == 60


# ---------------------------------------------------------------------------
# 3. DisneyStreamResolver & DisneyResolver variant cache & fps forwarding
# ---------------------------------------------------------------------------

def _make_disney_session():
    snap = SimpleNamespace(
        token="tok-v215",
        token_generation=1,
        expires_at=time.time() + 3600,
    )
    return SimpleNamespace(
        get_access_token_snapshot=lambda **kwargs: snap,
        get_access_token=lambda: "tok-v215",
        is_configured=lambda: True,
        get_state=lambda: "READY",
        get_status=lambda: {"state": "READY", "token_generation": 1, "expires_in_seconds": 3600},
        close=lambda: None,
    )


def test_stream_resolver_variant_aware_cache_and_fps_payload():
    assert BindingRecord("disney-linear-espn", "ref", "res").resolved_variant == ("", 0)

    sent_payloads = []

    def _fake_request(method, url, headers=None, body=None, **kwargs):
        sent_payloads.append(json.loads(body.decode("utf-8")))
        idx = len(sent_payloads)
        doc = {
            "stream": {
                "sources": [{"slide": {"url": f"https://cdn.example.invalid/v{idx}.m3u8?exp=9999999999"}}],
                "playbackRights": {"playbackRightsContext": "rc-1"},
            }
        }
        return HttpResponse(status=200, headers={}, body=json.dumps(doc).encode("utf-8"))

    pool = SimpleNamespace(request=_fake_request, close=lambda: None)
    sr = DisneyStreamResolver(session_manager=_make_disney_session(), http_pool=pool)
    sr.register_bindings([{"binding": "disney-linear-espn", "resource_id": "res-1", "content_type": "linear"}])

    u1 = sr.resolve_manifest("disney-linear-espn", max_resolution="1280x720", max_fps=30)
    u2 = sr.resolve_manifest("disney-linear-espn", max_resolution="1280x720", max_fps=30)
    assert u1 == u2
    assert len(sent_payloads) == 1
    assert sent_payloads[0]["playback"]["attributes"]["frameRates"] == [30]
    assert sent_payloads[0]["playback"]["attributes"]["maxSlideDuration"] == "15_MIN"

    # Re-registering same binding preserves resolved_variant & cached context
    sr.register_bindings([{"binding": "disney-linear-espn", "resource_id": "res-1", "content_type": "linear"}])
    u3 = sr.resolve_manifest("disney-linear-espn", max_resolution="1280x720", max_fps=30)
    assert u3 == u1
    assert len(sent_payloads) == 1

    # Different FPS variant triggers fresh upstream resolve
    u4 = sr.resolve_manifest("disney-linear-espn", max_resolution="1280x720", max_fps=60)
    assert u4 != u1
    assert len(sent_payloads) == 2
    assert sent_payloads[1]["playback"]["attributes"]["frameRates"] == [60]

    # Different resolution variant triggers fresh upstream resolve
    u5 = sr.resolve_manifest("disney-linear-espn", max_resolution="1920x1080", max_fps=60)
    assert u5 != u4
    assert len(sent_payloads) == 3
    assert sent_payloads[2]["playback"]["attributes"]["resolution"]["max"] == ["1920x1080"]
    sr.close()


def test_disney_resolver_preserves_license_context_and_resolves_new_variant_on_setting_change(monkeypatch):
    from resources.lib.disney import resolver as resolver_mod

    sent_payloads = []

    def _fake_request(method, url, headers=None, body=None, **kwargs):
        if "license" in url:
            return HttpResponse(status=200, headers={"content-type": "application/octet-stream"}, body=b"lic-ok")
        sent_payloads.append(json.loads(body.decode("utf-8")))
        idx = len(sent_payloads)
        doc = {
            "stream": {
                "sources": [{"slide": {"url": f"https://cdn.example.invalid/s{idx}.m3u8?exp=9999999999"}}],
                "playbackRights": {"playbackRightsContext": "rc-1"},
            }
        }
        return HttpResponse(status=200, headers={}, body=json.dumps(doc).encode("utf-8"))

    pool = SimpleNamespace(request=_fake_request, close=lambda: None)
    session = _make_disney_session()
    catalog = SimpleNamespace(
        get_bindings=lambda allow_stale=True: {
            "disney-linear-espn": {"resource_id": "res-1", "content_type": "linear"}
        },
        set_ttl_minutes=lambda m: None,
        close=lambda: None,
    )
    sr = DisneyStreamResolver(session_manager=session, catalog_client=catalog, http_pool=pool)

    light = device_profile.get_device_profile("light", hw=_hw())
    monkeypatch.setattr(resolver_mod, "get_device_profile", lambda: light)

    current_setting = {"disney_max_resolution": "auto"}
    monkeypatch.setattr(
        resolver_mod,
        "get_addon_setting",
        lambda key, default="": current_setting.get(key, default),
    )

    facade = DisneyResolver(session_manager=session, catalog_client=catalog, stream_resolver=sr)
    u_auto = facade.resolve_stream("disney-linear-espn")
    assert sent_payloads[-1]["playback"]["attributes"]["resolution"]["max"] == ["1280x720"]
    assert sent_payloads[-1]["playback"]["attributes"]["frameRates"] == [60]

    # Change setting to 720p30 and refresh_settings -> preserves active stream's license context (no 404!)
    current_setting["disney_max_resolution"] = "720p30"
    facade.refresh_settings()
    assert facade.max_resolution == "720p30"
    assert sr.get_license_context("disney-linear-espn") is not None
    lic_status, lic_body, _ = facade.proxy_license("disney-linear-espn", b"challenge")
    assert lic_status == 200 and lic_body == b"lic-ok"

    # Next tune resolves 720p@30 cleanly via variant-aware cache check
    u_720p30 = facade.resolve_stream("disney-linear-espn")
    assert u_720p30 != u_auto
    assert sent_payloads[-1]["playback"]["attributes"]["resolution"]["max"] == ["1280x720"]
    assert sent_payloads[-1]["playback"]["attributes"]["frameRates"] == [30]

    # Change setting to 1080p and refresh_settings -> resolves 1080p@60 cleanly
    current_setting["disney_max_resolution"] = "1080p"
    facade.refresh_settings()
    u_1080 = facade.resolve_stream("disney-linear-espn")
    assert u_1080 != u_720p30
    assert sent_payloads[-1]["playback"]["attributes"]["resolution"]["max"] == ["1920x1080"]
    assert sent_payloads[-1]["playback"]["attributes"]["frameRates"] == [60]
    facade.close()


def test_disney_m3u_and_configure_live_inputstream_emit_manual_osd_uniformly(monkeypatch):
    from resources.lib.kodi_views import configure_live_inputstream

    light = device_profile.get_device_profile("light", hw=_hw())
    monkeypatch.setattr(device_profile, "get_device_profile", lambda: light)

    for res_opt, expected_res, expected_bw in (
        ("auto", "720p", "8500000"),
        ("720p30", "720p", "5500000"),
        ("720p", "720p", "8500000"),
        ("1080p", "1080p", "9000000"),
    ):
        lines = http_server.FlowProxyHandler._disney_m3u_lines(
            "http://127.0.0.1:18080",
            {"disney-linear-espn": {"content_type": "linear", "title": "ESPN"}},
            res_opt,
            False,
            None,
        )
        joined = "\n".join(lines)
        assert "#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd" in joined
        assert "#KODIPROP:inputstream.adaptive.stream_selection_type=fixed-res" not in joined
        assert f"#KODIPROP:inputstream.adaptive.chooser_resolution_max={expected_res}" in joined
        assert f"#KODIPROP:inputstream.adaptive.chooser_bandwidth_max={expected_bw}" in joined

    class _FakeListItem:
        def __init__(self):
            self.props = {}

        def setProperty(self, k, v):
            self.props[k] = v

    for kwargs in (
        dict(manifest_kind="mpd", drm_legacy="org.w3.clearkey|abc"),
        dict(manifest_kind="hls", max_bandwidth=5500000, max_resolution="720p"),
        dict(manifest_kind="hls", max_bandwidth=8500000, max_resolution="720p"),
        dict(manifest_kind="hls", max_bandwidth=16000000, max_resolution="1080p"),
    ):
        li = _FakeListItem()
        configure_live_inputstream(li, **kwargs)
        assert li.props["inputstream.adaptive.stream_selection_type"] == "manual-osd"


# ---------------------------------------------------------------------------
# 4. http_server Connection: close on /disney/live and /disney/license
# ---------------------------------------------------------------------------

def test_http_server_disney_routes_enforce_connection_close(monkeypatch):
    assert http_server.APP_VERSION == "2.1.12"
    assert http_server.FlowProxyHandler.server_version == f"FlowProxy/{http_server.APP_VERSION}"

    fake_disney = SimpleNamespace(
        get_bindings=lambda allow_stale=True: {
            "disney-linear-espn": {"content_type": "linear", "title": "ESPN"}
        },
        resolve_stream=lambda binding: "https://cdn.example.invalid/live.m3u8",
        proxy_license=lambda binding, challenge: (200, b"lic-ok", {"Content-Type": "application/octet-stream"}),
    )

    prev_disney = http_server.FlowProxyHandler.disney_resolver
    monkeypatch.setattr(http_server, "disney_active", lambda force=False: True)
    http_server.FlowProxyHandler.disney_resolver = fake_disney
    srv, port = http_server.create_flow_server(0)
    thr = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
    thr.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        conn.request("GET", "/disney/live/disney-linear-espn.m3u8")
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 302
        assert resp.getheader("Location") == "https://cdn.example.invalid/live.m3u8"
        assert (resp.getheader("Connection") or "").lower() == "close"
        conn.close()

        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        conn2.request("POST", "/disney/license/disney-linear-espn", body=b"challenge-bytes", headers={"Content-Length": "15"})
        resp2 = conn2.getresponse()
        body2 = resp2.read()
        assert resp2.status == 200
        assert body2 == b"lic-ok"
        assert (resp2.getheader("Connection") or "").lower() == "close"
        conn2.close()
    finally:
        http_server.FlowProxyHandler.disney_resolver = prev_disney
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 5. PvrFullscreenGuard & Kodi player hook
# ---------------------------------------------------------------------------

def _make_guard(
    *,
    conds=None,
    win_id=10700,
    dialog_id=WINDOW_INVALID_ID,
    rpc_fn=None,
    playing_file_fn=None,
    info_label_fn=None,
):
    state = dict(
        conds={
            "Player.HasMedia": True,
            "Player.HasVideo": True,
            "Window.IsActive(fullscreenvideo)": False,
        }
    )
    if conds:
        state["conds"].update(conds)
    builtins = []
    logs = []
    rpc_calls = []

    def _get_cond(name):
        return bool(state["conds"].get(name, False))

    def _exec(cmd):
        builtins.append(cmd)

    def _win():
        return win_id() if callable(win_id) else win_id

    def _dlg():
        return dialog_id() if callable(dialog_id) else dialog_id

    def _info(label):
        if callable(info_label_fn):
            return info_label_fn(label)
        return ""

    def _rpc(method, params=None):
        rpc_calls.append((method, params))
        if rpc_fn is not None:
            return rpc_fn(method, params)
        return {"result": {"value": 3}}

    guard = PvrFullscreenGuard(
        get_cond_visibility=_get_cond,
        execute_builtin=_exec,
        get_current_window_id=_win,
        jsonrpc_fn=_rpc,
        playing_file_fn=playing_file_fn,
        log_fn=logs.append,
        get_current_dialog_id=_dlg,
        get_info_label=_info,
    )
    return guard, state["conds"], builtins, logs, rpc_calls


@pytest.mark.parametrize("win_id", sorted(LAUNCHER_WINDOW_IDS))
def test_pvr_guard_arms_and_recovers_once_from_launcher_windows(win_id):
    guard, _conds, builtins, logs, rpc_calls = _make_guard(win_id=win_id)
    guard.on_playback_started(f"{PVR_TV_PREFIX}123.pvr", win_id, now_mono=100.0)
    assert guard.has_pending() is True

    # Before on_av_started -> does not trigger
    assert guard.tick(now_mono=100.8) is False
    assert builtins == []

    # AV started at 101.0 -> before settle delay (0.6s) does not trigger
    guard.on_av_started(now_mono=101.0)
    assert guard.tick(now_mono=101.0 + SETTLE_DELAY_SEC - 0.05) is False
    assert builtins == []

    # After settle delay -> triggers once and disarms
    assert guard.tick(now_mono=101.0 + SETTLE_DELAY_SEC) is True
    assert builtins == ["ActivateWindow(fullscreenvideo)"]
    assert logs == ["PVR fullscreen handoff recovery: ActivateWindow(fullscreenvideo)"]
    assert guard.has_pending() is False
    assert len(rpc_calls) == 1

    # One-shot: second tick is a no-op
    assert guard.tick(now_mono=102.0) is False
    assert len(builtins) == 1


def test_pvr_guard_ignores_non_pvr_or_non_launcher():
    guard, _c, builtins, _l, _r = _make_guard(win_id=10000)
    guard.on_playback_started("plugin://service.iptv.flowproxy/?action=play", 10000, now_mono=10.0)
    assert guard.has_pending() is False

    guard.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10025, now_mono=10.0)
    assert guard.has_pending() is False

    # Callbacks never touch UI or RPC
    assert builtins == []


def test_pvr_guard_callbacks_never_call_kodi_ui_or_rpc():
    called = []
    guard = PvrFullscreenGuard(
        get_cond_visibility=lambda c: called.append(("cond", c)) or True,
        execute_builtin=lambda c: called.append(("exec", c)),
        get_current_window_id=lambda: called.append(("win",)) or 10000,
        jsonrpc_fn=lambda m, p=None: called.append(("rpc", m)) or {"result": {"value": 3}},
        playing_file_fn=lambda: called.append(("file",)) or "",
    )
    guard.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10000, now_mono=1.0)
    guard.on_av_started(now_mono=1.1)
    guard.on_playback_ended()
    assert called == []


def test_pvr_guard_expires_after_max_wait():
    guard, _c, builtins, _l, _r = _make_guard(win_id=10700)
    guard.on_playback_started(f"{PVR_TV_PREFIX}5.pvr", 10700, now_mono=10.0)
    guard.on_av_started(now_mono=25.0)
    assert guard.tick(now_mono=10.0 + MAX_WAIT_SEC + 0.1) is False
    assert guard.has_pending() is False
    assert builtins == []


def test_pvr_guard_aborts_on_playback_ended():
    guard, _c, builtins, _l, _r = _make_guard(win_id=10700)
    guard.on_playback_started(f"{PVR_TV_PREFIX}5.pvr", 10700, now_mono=10.0)
    guard.on_av_started(now_mono=10.1)
    guard.on_playback_ended()
    assert guard.has_pending() is False
    assert guard.tick(now_mono=11.0) is False
    assert builtins == []


def test_pvr_guard_checks_all_conditions_and_blocking_dialogs():
    # 1. Not HasVideo
    g, _c, b, _l, _r = _make_guard(conds={"Player.HasVideo": False}, win_id=10700)
    g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
    g.on_av_started(now_mono=1.1)
    assert g.tick(now_mono=2.0) is False and b == []

    # 2. playing_file_fn changed away from PVR TV
    g, _c, b, _l, _r = _make_guard(win_id=10700, playing_file_fn=lambda: "http://127.0.0.1/other.mpd")
    g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
    g.on_av_started(now_mono=1.1)
    assert g.tick(now_mono=2.0) is False and b == []

    # 3. Already fullscreenvideo
    g, _c, b, _l, _r = _make_guard(conds={"Window.IsActive(fullscreenvideo)": True}, win_id=10700)
    g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
    g.on_av_started(now_mono=1.1)
    assert g.tick(now_mono=2.0) is False and b == []

    # 4. User navigated to a different window
    cur_win = {"id": 10700}
    g = PvrFullscreenGuard(
        get_cond_visibility=lambda c: c in ("Player.HasMedia", "Player.HasVideo"),
        execute_builtin=lambda c: b.append(c),
        get_current_window_id=lambda: cur_win["id"],
        jsonrpc_fn=lambda m, p=None: {"result": {"value": 3}},
    )
    b.clear()
    g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
    g.on_av_started(now_mono=1.1)
    cur_win["id"] = 10025
    assert g.tick(now_mono=2.0) is False and b == []

    # 5. Any blocking dialog active
    for dlg in BLOCKING_DIALOGS:
        g, _c, b, _l, _r = _make_guard(conds={f"Window.IsActive({dlg})": True}, win_id=10700)
        g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
        g.on_av_started(now_mono=1.1)
        assert g.tick(now_mono=2.0) is False and b == []

    # 6. switchtofullscreenchanneltypes disabled (0 or 2)
    for val in (0, 2):
        g, _c, b, _l, _r = _make_guard(win_id=10700, rpc_fn=lambda m, p=None, v=val: {"result": {"value": v}})
        g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=1.0)
        g.on_av_started(now_mono=1.1)
        assert g.tick(now_mono=2.0) is False and b == []


def test_pvr_guard_caches_setting_and_defaults_to_3_on_rpc_error():
    rpc_responses = [
        {"result": {"value": 1}},
        {"result": {"value": 0}},
    ]
    g, _c, builtins, _l, rpc_calls = _make_guard(
        win_id=10700,
        rpc_fn=lambda m, p=None: rpc_responses.pop(0),
    )

    # First tune at t=10 -> caches value=1
    g.on_playback_started(f"{PVR_TV_PREFIX}1.pvr", 10700, now_mono=10.0)
    g.on_av_started(now_mono=10.1)
    assert g.tick(now_mono=11.0) is True
    assert len(rpc_calls) == 1

    # Second tune within SETTING_CACHE_TTL_SEC -> uses cached 1 without RPC call
    g.on_playback_started(f"{PVR_TV_PREFIX}2.pvr", 10700, now_mono=50.0)
    g.on_av_started(now_mono=50.1)
    assert g.tick(now_mono=51.0) is True
    assert len(rpc_calls) == 1
    assert len(builtins) == 2

    # Third tune after SETTING_CACHE_TTL_SEC -> re-queries RPC, gets 0, skips FullScreen
    t_expired = 11.0 + SETTING_CACHE_TTL_SEC + 1.0
    g.on_playback_started(f"{PVR_TV_PREFIX}3.pvr", 10700, now_mono=t_expired)
    g.on_av_started(now_mono=t_expired + 0.1)
    assert g.tick(now_mono=t_expired + 1.0) is False
    assert len(rpc_calls) == 2
    assert len(builtins) == 2

    # Error response defaults to 3 (allows recovery)
    g_err, _c, builtins_err, _l, _rc = _make_guard(
        win_id=10700,
        rpc_fn=lambda m, p=None: (_ for _ in ()).throw(RuntimeError("rpc down")),
    )
    g_err.on_playback_started(f"{PVR_TV_PREFIX}4.pvr", 10700, now_mono=10.0)
    g_err.on_av_started(now_mono=10.1)
    assert g_err.tick(now_mono=11.0) is True
    assert builtins_err == ["ActivateWindow(fullscreenvideo)"]


def test_pvr_guard_early_av_started_before_playback_started():
    guard, _c, builtins, _l, _r = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
    )
    # onAVStarted fires before onPlayBackStarted within 3.0s
    guard.on_av_started(now_mono=100.0)
    guard.on_playback_started(now_mono=100.2)
    assert guard.has_pending() is True
    # Before settle delay (100.0 + 0.6) -> still pending
    assert guard.tick(now_mono=100.5) is False
    assert builtins == []
    # At 100.6 -> recovers using adopted _early_av_mono!
    assert guard.tick(now_mono=100.6) is True
    assert builtins == ["ActivateWindow(fullscreenvideo)"]
    assert guard.has_pending() is False

    # Stale early AV (> 3.0s old) is NOT adopted
    guard2, _c2, builtins2, _l2, _r2 = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
    )
    guard2.on_av_started(now_mono=10.0)
    guard2.on_playback_started(now_mono=14.0)
    assert guard2.tick(now_mono=14.8) is False
    assert builtins2 == []
    guard2.on_av_started(now_mono=14.9)
    assert guard2.tick(now_mono=15.5) is True
    assert builtins2 == ["ActivateWindow(fullscreenvideo)"]


def test_pvr_guard_transient_fullscreen_before_settle_permanently_disarms():
    guard, conds, builtins, _l, _r = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
    )
    guard.on_playback_started(now_mono=10.0)
    guard.on_av_started(now_mono=10.1)

    # Kodi briefly enters fullscreen during settle window, then user exits back to EPG
    conds["Window.IsActive(fullscreenvideo)"] = True
    assert guard.tick(now_mono=10.2) is False
    assert guard.has_pending() is False

    conds["Window.IsActive(fullscreenvideo)"] = False
    assert guard.tick(now_mono=11.0) is False
    assert builtins == []


def test_pvr_guard_main_thread_window_capture_and_dialog_id_and_tv_detection():
    # 1. Non-launcher window captured on first tick -> permanently disarms (e.g. zapping in fullscreen)
    g1, _c1, b1, _l1, _r1 = _make_guard(conds={"Pvr.IsPlayingTv": True}, win_id=12005)
    g1.on_playback_started(now_mono=10.0)
    g1.on_av_started(now_mono=10.1)
    assert g1.tick(now_mono=10.2) is False
    assert g1.has_pending() is False
    assert g1.tick(now_mono=11.0) is False and b1 == []

    # 2. Modal dialog via getCurrentWindowDialogId() != 9999 (e.g. 10101 progressdialog) blocks recovery
    g2, _c2, b2, _l2, _r2 = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
        dialog_id=10101,
    )
    g2.on_playback_started(now_mono=10.0)
    g2.on_av_started(now_mono=10.1)
    assert g2.tick(now_mono=11.0) is False
    assert b2 == []
    for required_dlg in (
        "progressdialog",
        "extendedprogressdialog",
        "favourites",
        "infodialog",
        "playerprocessinfo",
        "addonsettings",
    ):
        assert required_dlg in BLOCKING_DIALOGS

    # 3. Dialog opens during RPC setting check -> immediate re-check before ActivateWindow blocks it
    dlg_state = {"id": WINDOW_INVALID_ID}

    def _rpc_opening_dialog(method, params=None):
        dlg_state["id"] = 10101
        return {"result": {"value": 3}}

    g3, _c3, b3, _l3, _r3 = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
        dialog_id=lambda: dlg_state["id"],
        rpc_fn=_rpc_opening_dialog,
    )
    g3.on_playback_started(now_mono=10.0)
    g3.on_av_started(now_mono=10.1)
    assert g3.tick(now_mono=11.0) is False
    assert b3 == []

    # 4. Pvr.IsPlayingTv works even if playing_file_fn returns http://127.0.0.1:18080/...
    g4, _c4, b4, _l4, _r4 = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10700,
        playing_file_fn=lambda: "http://127.0.0.1:18080/play/telefe",
    )
    g4.on_playback_started(now_mono=10.0)
    g4.on_av_started(now_mono=10.1)
    assert g4.tick(now_mono=11.0) is True
    assert b4 == ["ActivateWindow(fullscreenvideo)"]

    # 5. Player.Filenameandpath fallback works when Pvr.IsPlayingTv is False
    g5, _c5, b5, _l5, _r5 = _make_guard(
        conds={"Pvr.IsPlayingTv": False},
        win_id=10700,
        info_label_fn=lambda lbl: f"{PVR_TV_PREFIX}42.pvr" if lbl == "Player.Filenameandpath" else "",
    )
    g5.on_playback_started(now_mono=10.0)
    g5.on_av_started(now_mono=10.1)
    assert g5.tick(now_mono=11.0) is True
    assert b5 == ["ActivateWindow(fullscreenvideo)"]

    # 6. Neither Pvr.IsPlayingTv nor pvr:// path -> blocked
    g6, _c6, b6, _l6, _r6 = _make_guard(
        conds={"Pvr.IsPlayingTv": False},
        win_id=10700,
        playing_file_fn=lambda: "",
        info_label_fn=lambda lbl: "",
    )
    g6.on_playback_started(now_mono=10.0)
    g6.on_av_started(now_mono=10.1)
    assert g6.tick(now_mono=11.0) is False
    assert b6 == []


def test_create_kodi_player_hook_has_zero_cpp_calls_in_callbacks(monkeypatch):
    cpp_calls = []

    class _FakePlayerBase:
        def getPlayingFile(self):
            cpp_calls.append("getPlayingFile")
            raise RuntimeError("must not be called inside xbmc.Player callback")

    def _boom_win():
        cpp_calls.append("getCurrentWindowId")
        raise RuntimeError("must not be called inside xbmc.Player callback")

    fake_xbmc = SimpleNamespace(Player=_FakePlayerBase)
    fake_xbmcgui = SimpleNamespace(getCurrentWindowId=_boom_win)
    monkeypatch.setattr(pvr_fullscreen_guard, "xbmc", fake_xbmc)
    monkeypatch.setattr(pvr_fullscreen_guard, "xbmcgui", fake_xbmcgui)

    guard, _c, builtins, _l, _r = _make_guard(
        conds={"Pvr.IsPlayingTv": True},
        win_id=10702,
    )
    hook = create_kodi_player_hook(guard)

    hook.onPlayBackStarted()
    assert guard.has_pending() is True
    hook.onAVStarted()
    assert cpp_calls == []

    # Move av timestamp back past settle delay and tick on main thread
    with guard._lock:
        guard._av_started_mono -= 1.0
    assert guard.tick() is True
    assert builtins == ["ActivateWindow(fullscreenvideo)"]
    assert cpp_calls == []

    # Stopped / Ended / Error clear pending safely with zero C++ calls
    hook.onPlayBackStarted()
    assert guard.has_pending() is True
    hook.onPlayBackStopped()
    assert guard.has_pending() is False

    hook.onPlayBackStarted()
    hook.onPlayBackEnded()
    assert guard.has_pending() is False

    hook.onPlayBackStarted()
    hook.onPlayBackError()
    assert guard.has_pending() is False
    assert cpp_calls == []


def test_prewarm_store_rejects_stale_app_version(tmp_path):
    m3u = b"#EXTM3U\n#EXTINF:-1,Ch\nhttp://127.0.0.1:18080/play/ch\n"
    assert prewarm_store.save_playlist_snapshot(
        str(tmp_path), m3u, 18080, channel_count=1, fsync=False, app_version="2.1.4"
    )
    # Matching version or empty expected_version loads cleanly
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is not None
    assert (
        prewarm_store.load_playlist_snapshot(
            str(tmp_path), expected_port=18080, expected_version="2.1.4"
        )
        is not None
    )
    # Stale version rejected
    assert (
        prewarm_store.load_playlist_snapshot(
            str(tmp_path), expected_port=18080, expected_version="2.1.5"
        )
        is None
    )
    # Saving with 2.1.5 succeeds for expected_version="2.1.5"
    assert prewarm_store.save_playlist_snapshot(
        str(tmp_path), m3u, 18080, channel_count=1, fsync=False, app_version="2.1.5"
    )
    snap = prewarm_store.load_playlist_snapshot(
        str(tmp_path), expected_port=18080, expected_version="2.1.5"
    )
    assert snap is not None and snap.meta.get("app_version") == "2.1.5"


# ---------------------------------------------------------------------------
# 6. service.py integration (wait_sec=0.5 when armed, tick called)
# ---------------------------------------------------------------------------

def test_service_main_integrates_pvr_fullscreen_guard(monkeypatch):
    import service as service_mod

    assert service_mod.ADDON_VERSION == "2.1.12"

    wait_args = []
    ticks = []
    loop_step = {"n": 0}

    class _FakeMonitor:
        def abortRequested(self):
            return loop_step["n"] >= 3

        def waitForAbort(self, timeout=0):
            wait_args.append(timeout)
            loop_step["n"] += 1
            return loop_step["n"] >= 3

    class _FakeGuard:
        def __init__(self, *args, **kwargs):
            self.armed = True

        def has_pending(self):
            return self.armed

        def tick(self, now_mono=None):
            ticks.append(now_mono)
            self.armed = False
            return False

    fake_xbmc = SimpleNamespace(
        Monitor=_FakeMonitor,
        getCondVisibility=lambda c: False,
    )

    monkeypatch.setattr(service_mod, "IN_KODI", True)
    monkeypatch.setattr(service_mod, "xbmc", fake_xbmc)
    monkeypatch.setattr(service_mod, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service_mod, "PvrFullscreenGuard", _FakeGuard)
    monkeypatch.setattr(service_mod, "create_kodi_player_hook", lambda g: SimpleNamespace(guard=g))
    monkeypatch.setattr(
        service_mod,
        "create_flow_server",
        lambda port: (
            SimpleNamespace(
                serve_forever=lambda: None,
                server_close=lambda: None,
                shutdown=lambda: None,
                stop_event=threading.Event(),
                close_active_sockets=lambda: None,
            ),
            18080,
        ),
    )
    monkeypatch.setattr(service_mod, "_ensure_dependencies_and_settings", lambda p: SimpleNamespace(reload_needed=False, created=False))
    monkeypatch.setattr(service_mod, "_warmup", lambda: None)
    monkeypatch.setattr(service_mod, "shutdown_server", lambda: None)

    service_mod.main()
    assert wait_args == [0.5, 2, 2]
    assert len(ticks) == 2
