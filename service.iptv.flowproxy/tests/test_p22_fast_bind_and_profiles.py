"""
P22: bind/cierre rápido, perfiles de hardware, prewarm_store atómico y
regresión cero de snapshot_reader de Disney+.

Compatibilidad: Python 3.8-3.14 (solo stdlib, sin xbmc en tiempo de prueba).
Cero secretos: solo valores de prueba evidentes y falsos.
"""

from __future__ import annotations

import gzip
import hashlib
import http.server
import json
import os
import stat
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

import pytest

from resources.lib import prewarm_store
from resources.lib.device_profile import (
    HardwareInfo,
    ProfileParams,
    classify_hardware,
    get_device_profile,
    reset_device_profile_cache,
)
from resources.lib.disney.session import (
    AuthState,
    DisneySessionManager,
    ReauthRequiredError,
    SESSION_ROLE_SNAPSHOT_READER,
)
from resources.lib.http_server import (
    ThreadedHTTPServer,
    create_flow_server,
)

import service

ADDON_XML = Path(__file__).resolve().parent.parent / "addon.xml"
DISNEY_SESSION_PY = (
    Path(__file__).resolve().parent.parent / "resources" / "lib" / "disney" / "session.py"
)


# ------------------------------------------------------------------ 1. addon.xml

def test_addon_xml_declares_version_2_0_4():
    root = ET.parse(ADDON_XML).getroot()
    assert root.get("id") == "service.iptv.flowproxy"
    assert root.get("version") == "2.1.11"
    assert service.ADDON_VERSION == "2.1.11"


# ------------------------------------------------- 2. prewarm_store: atomic I/O

def _m3u(port: int) -> bytes:
    return (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="101",Canal Test\n'
        + f"http://127.0.0.1:{port}/live/test.mpd".encode("ascii")
        + b"\n"
    )


def _bad_m3u_variants() -> list:
    return [
        b"#EXTM3U\nftp://example.com/stream.mpd\n",  # esquema no permitido
        b"#EXTM3U\nhttps://user:pass@example.com/stream.mpd\n",  # credenciales en URL
        b"#EXTM3U\nhttps://cdn.example.invalid/live.m3u8?token=fake_secret_val\n",  # token=
        b"#EXTM3U\nhttp://127.0.0.1:18080/x eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\n",  # JWT-like
        b"#EXTM3U\nhttp://127.0.0.1:18080/x 0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef\n",  # ClearKey-like
        b"#EXTM3U\nhttp://127.0.0.1:18080/x refresh_token=abc\n",  # literal secreta
        b"",  # vacio
    ]


def test_prewarm_accepts_clean_public_https_direct_url_and_rejects_tokens(tmp_path):
    port = 18080
    clean_m3u = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="101",Canal Directo\n'
        b"https://cdn.example.invalid/live/ch101/master.m3u8\n"
    )
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), clean_m3u, port, channel_count=1) is True
    snap = prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=port)
    assert snap is not None and snap.payload == clean_m3u

    for bad_url in (
        b"#EXTM3U\nhttps://cdn.example.invalid/live/ch101/master.m3u8?token=abc123\n",
        b"#EXTM3U\nhttps://cdn.example.invalid/live/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig/m.m3u8\n",
        b"#EXTM3U\nhttps://cdn.example.invalid/live?k=0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef\n",
    ):
        bad_dir = tmp_path / f"bad_{hashlib.sha256(bad_url).hexdigest()[:8]}"
        bad_dir.mkdir()
        assert prewarm_store.save_playlist_snapshot(str(bad_dir), bad_url, port, channel_count=1) is False


def test_prewarm_playlist_missing_returns_none(tmp_path):
    assert prewarm_store.load_playlist_snapshot(str(tmp_path)) is None


@pytest.mark.parametrize("bad", _bad_m3u_variants())
def test_prewarm_rejects_non_local_urls_and_secrets(tmp_path, bad):
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), bad, 18080) is False
    assert not (tmp_path / prewarm_store.PLAYLIST_NAME).exists()


def test_playlist_safe_allows_espn_game_pass_and_rejects_secret_kv():
    safe_m3u = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="espn-gp",ESPN Game Pass\n'
        b"http://127.0.0.1:18080/live/espn_gp.mpd\n"
    )
    assert prewarm_store._playlist_safe(safe_m3u) is True

    bad_pass = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="1",Canal\n'
        b"http://127.0.0.1:18080/live/ch.m3u8?password=123\n"
    )
    assert prewarm_store._playlist_safe(bad_pass) is False

    bad_auth = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="1",Canal\n'
        b"http://127.0.0.1:18080/live/ch.m3u8|Authorization=Bearer xyz\n"
    )
    assert prewarm_store._playlist_safe(bad_auth) is False


def test_prewarm_playlist_save_load_etag_and_mode(tmp_path):
    port = 18111
    payload = _m3u(port)
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, port, channel_count=1) is True
    path = tmp_path / prewarm_store.PLAYLIST_NAME
    assert path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, oct(stat.S_IMODE(path.stat().st_mode))
    snap = prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=port)
    assert snap is not None
    assert snap.payload == payload
    assert snap.is_gzip is False
    assert snap.etag == '"%s"' % hashlib.sha256(payload).hexdigest()[:32]
    # Puerto distinto -> invalido
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=9999) is None
    # Edad maxima negativa -> caducado
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=port, max_age_s=-1) is None


def test_prewarm_epg_save_load_gzip_etag_and_mode(tmp_path):
    xml = b"<?xml version='1.0' encoding='UTF-8'?><tv></tv>"
    assert prewarm_store.save_epg_snapshot(
        str(tmp_path), xml, is_gzip=False, program_count=3
    ) is True
    path = tmp_path / prewarm_store.EPG_NAME
    assert path.is_file() and path.read_bytes()[:2] == b"\x1f\x8b"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    snap = prewarm_store.load_epg_snapshot(str(tmp_path))
    assert snap is not None and snap.is_gzip is True
    assert gzip.decompress(snap.payload) == xml
    assert snap.etag == '"%s"' % hashlib.sha256(path.read_bytes()).hexdigest()[:32]


# ------------------------------------------- 3. device_profile: Linux vs Android

def _hw(
    *,
    ram_mib,
    ram_avail_mib=700,
    cma_mib=256,
    spoofed_ram=False,
    arch="armv7",
    bits=32,
    platform="linux",
    cpu_count=4,
    soc_hint="Amlogic",
    embedded_linux=False,
    py_version=(3, 9),
) -> HardwareInfo:
    return HardwareInfo(
        ram_mib=ram_mib,
        ram_avail_mib=ram_avail_mib,
        cma_mib=cma_mib,
        spoofed_ram=spoofed_ram,
        arch=arch,
        bits=bits,
        platform=platform,
        cpu_count=cpu_count,
        soc_hint=soc_hint,
        py_version=py_version,
        embedded_linux=embedded_linux,
    )


def test_coreelec_linux_1gb_is_light_linux_profile():
    reset_device_profile_cache()
    hw = _hw(ram_mib=1024, arch="armv7", bits=32, platform="linux", embedded_linux=True)
    assert classify_hardware(hw) == "light"
    prof = get_device_profile(mode_override="auto", hw=hw)
    assert isinstance(prof, ProfileParams)
    assert prof.tier == "light"
    assert prof.subprofile == "light_linux"
    assert prof.local_logos_only_default is False
    assert prof.http_server_workers >= 4
    assert prof.http_server_workers == 8


def test_android_1gb_is_light_restrictivo_profile():
    reset_device_profile_cache()
    hw = _hw(ram_mib=1024, arch="armv8", bits=64, platform="android", embedded_linux=False)
    assert classify_hardware(hw) == "light"
    prof = get_device_profile(mode_override="auto", hw=hw)
    assert prof.tier == "light"
    assert prof.subprofile == "light"
    assert prof.local_logos_only_default is True  # restrictivo: logos solo locales
    assert prof.http_server_workers == 6


# -------------------------------------------------- 4. cierre rapido en stop

def _start_serve_forever(server: ThreadedHTTPServer) -> threading.Thread:
    thr = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thr.start()
    return thr


def test_http_server_stop_event_closes_under_300ms():
    server, _port = create_flow_server(0)
    thr = _start_serve_forever(server)
    time.sleep(0.15)
    try:
        t0 = time.monotonic()
        server.stop_event.set()
        server.shutdown()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.3
    finally:
        thr.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


def test_service_shutdown_server_under_300ms():
    server, _port = create_flow_server(0)
    thr = _start_serve_forever(server)
    time.sleep(0.15)
    service._current_httpd = server
    service._stop_event.set()
    try:
        t0 = time.monotonic()
        service.shutdown_server()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.3
        assert service._current_httpd is None
        assert service._stop_event.is_set()
    finally:
        service._current_httpd = None
        service._stop_event.clear()
        thr.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


def test_aborted_and_monitor_stop_event():
    service._stop_event.clear()
    try:

        class SilentMonitor:
            def abortRequested(self) -> bool:
                return False

        assert service._aborted() is False
        assert service._aborted(SilentMonitor()) is False

        service._stop_event.set()
        assert service._aborted() is True
        assert service._aborted(SilentMonitor()) is True

        mon = service._StopAwareMonitor(SilentMonitor())
        assert mon.abortRequested() is True
        assert mon.waitForAbort(0) is True
    finally:
        service._stop_event.clear()


# -------------------------------------------------- 5. snapshot_reader Disney+

def _write_session(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def test_disney_session_module_exists():
    assert DISNEY_SESSION_PY.is_file()


def test_snapshot_reader_auto_forced_without_refresh_token(tmp_path):
    sess = tmp_path / "disney_session.json"
    _write_session(
        sess,
        {
            "access_token": "test.access.token.value",
            "expires_at": time.time() + 100000,
            "coordinator_managed": True,
        },
    )
    mgr = DisneySessionManager(session_path=sess, role="single_writer")
    # La carga perezosa fuerza el rol al aplicar la sesion de disco.
    snap = mgr.get_access_token_snapshot()
    assert mgr.role == SESSION_ROLE_SNAPSHOT_READER
    assert snap is not None
    assert snap.token == "test.access.token.value"
    assert mgr.get_state() == AuthState.READY
    gen_before = mgr.token_generation
    # snapshot_reader nunca escribe ni rota el refresh_token ni llama a upstream
    with pytest.raises(PermissionError):
        mgr.save_session({"access_token": "other"})
    again = mgr.refresh_if_generation()
    assert again is not None
    assert again.token == snap.token
    assert mgr.token_generation == gen_before  # sin rotacion


def test_snapshot_reader_stale_fails_closed_no_network(tmp_path):
    sess = tmp_path / "disney_session.json"
    # Vigente en disco pero fuera del margen de seguridad: fail-closed sin red.
    _write_session(
        sess,
        {
            "access_token": "test.access.token.value",
            "expires_at": time.time() + 120,
            "coordinator_managed": True,
        },
    )
    mgr = DisneySessionManager(session_path=sess, role="snapshot_reader")
    assert mgr.get_access_token_snapshot() is None
    assert mgr.get_state() == AuthState.SNAPSHOT_EXPIRED
    gen_before = mgr.token_generation
    # snapshot_reader no rota ni consulta upstream: no hay generacion nueva
    again = mgr.refresh_if_generation()
    assert again is not None
    assert again.token == "test.access.token.value"
    assert mgr.token_generation == gen_before


def test_snapshot_reader_past_expiry_raises_without_upstream(tmp_path):
    sess = tmp_path / "disney_session.json"
    _write_session(
        sess,
        {
            "access_token": "test.access.token.value",
            "expires_at": time.time() - 10,
            "coordinator_managed": True,
        },
    )
    mgr = DisneySessionManager(session_path=sess, role="snapshot_reader")
    assert mgr.get_access_token_snapshot() is None
    # Sin refresh_token y sin snapshot valido: ReauthRequiredError, nunca upstream.
    with pytest.raises(ReauthRequiredError):
        mgr.refresh_if_generation()


def test_snapshot_reader_keeps_single_writer_when_refresh_token_present(tmp_path):
    sess = tmp_path / "disney_session.json"
    _write_session(
        sess,
        {
            "access_token": "test.access.token.value",
            "refresh_token": "test.refresh.token.value",
            "expires_at": time.time() + 100000,
            "coordinator_managed": True,
        },
    )
    mgr = DisneySessionManager(session_path=sess, role="single_writer")
    assert mgr.role == "single_writer"


# ---------------------- 6. /status subprofile, semaforo, /epg.xml.gz y PVR cold-start

def test_status_includes_subprofile(monkeypatch):
    reset_device_profile_cache()
    hw = _hw(ram_mib=1024, arch="armv7", bits=32, platform="linux", embedded_linux=True)
    prof = get_device_profile(mode_override="auto", hw=hw)
    import resources.lib.device_profile as dp_mod
    monkeypatch.setattr(dp_mod, "get_hardware_info", lambda: hw)
    monkeypatch.setattr(dp_mod, "get_device_profile", lambda mode_override=None, hw=None: prof)

    server, port = create_flow_server(0)
    thr = _start_serve_forever(server)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=3.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
        assert "profile" in data
        assert data["profile"]["tier"] == "light"
        assert data["profile"]["subprofile"] == "light_linux"
    finally:
        reset_device_profile_cache()
        server.stop_event.set()
        server.shutdown()
        thr.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


def test_threaded_http_server_real_semaphore_bounds_concurrency():
    lock = threading.Lock()
    state = {"active": 0, "max_active": 0, "completed": 0}
    two_active = threading.Event()
    release = threading.Event()

    class _SlowHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            with lock:
                state["active"] += 1
                if state["active"] > state["max_active"]:
                    state["max_active"] = state["active"]
                if state["active"] == 2:
                    two_active.set()
            release.wait(timeout=2.0)
            with lock:
                state["active"] -= 1
                state["completed"] += 1
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):  # noqa: A002
            pass

    class _BoundedServer(ThreadedHTTPServer):
        max_workers = 2

    server = _BoundedServer(("127.0.0.1", 0), _SlowHandler)
    port = int(server.server_address[1])
    thr = _start_serve_forever(server)
    errors = []
    rejected = []

    def _hit():
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=3.0) as r:
                assert r.read() == b"ok"
        except urllib.error.HTTPError as exc:  # R7: pool lleno -> 503 no bloqueante
            if exc.code == 503:
                rejected.append(exc.code)
            else:
                errors.append(exc)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    clients = [threading.Thread(target=_hit, daemon=True) for _ in range(4)]
    try:
        for c in clients:
            c.start()
        assert two_active.wait(timeout=1.5)
        time.sleep(0.1)
        with lock:
            assert state["max_active"] <= 2
        release.set()
        for c in clients:
            c.join(timeout=3.0)
        assert not errors
        assert state["completed"] >= 2
        assert state["completed"] + len(rejected) == 4
        assert state["max_active"] <= 2
    finally:
        release.set()
        server.stop_event.set()
        server.shutdown()
        thr.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


def test_epg_xml_gz_cache_and_etag_304(tmp_path, monkeypatch):
    import resources.lib.http_server as hs_mod

    xml_bytes = b'<?xml version="1.0" encoding="UTF-8"?><tv><channel id="101"></channel></tv>'
    assert prewarm_store.save_epg_snapshot(str(tmp_path), xml_bytes, is_gzip=False, program_count=1) is True
    monkeypatch.setattr(hs_mod, "_get_cached_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(hs_mod.FlowProxyHandler, "resolver", None)

    server, port = create_flow_server(0)
    thr = _start_serve_forever(server)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/epg.xml.gz", timeout=3.0) as resp:
            assert resp.status == 200
            assert "gzip" in (resp.headers.get("Content-Type") or "").lower()
            etag = resp.headers.get("ETag")
            assert etag
            body = resp.read()
            assert gzip.decompress(body) == xml_bytes

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/epg.xml.gz",
            headers={"If-None-Match": etag},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=3.0)
        assert exc_info.value.code == 304
    finally:
        server.stop_event.set()
        server.shutdown()
        thr.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


def test_repair_cold_start_pvr_reloads_on_zero_channels_even_when_unchanged(monkeypatch):
    reloaded = []

    class _FakeMonitor:
        def abortRequested(self):  # noqa: N802
            return False

        def waitForAbort(self, timeout=0):  # noqa: N802
            return False

    class _FakeXbmc:
        Monitor = _FakeMonitor

        @staticmethod
        def executeJSONRPC(payload):  # noqa: N802
            return "{}"

    monkeypatch.setattr(service, "IN_KODI", True)
    monkeypatch.setattr(service, "xbmc", _FakeXbmc)
    monkeypatch.setattr(service, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service, "is_player_active", lambda: False)
    monkeypatch.setattr(service, "is_addon_installed", lambda addon_id: True)
    monkeypatch.setattr(service, "wait_for_pvr_settle", lambda *a, **kw: (True, 0))
    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kw: reloaded.append(kw) or True)

    service._stop_event.clear()
    service._repair_cold_start_pvr(provision_changed=False, timeout=1.0, poll_interval=0.05, empty_confirm_samples=1)
    assert len(reloaded) == 1


def test_repair_cold_start_pvr_changed_unsettled_reloads_while_unchanged_skips(monkeypatch):
    reloaded = []
    seen_timeouts = []
    settle_result = {"val": None}

    class _FakeMonitor:
        def abortRequested(self):  # noqa: N802
            return False

        def waitForAbort(self, timeout=0):  # noqa: N802
            return False

    class _FakeXbmc:
        Monitor = _FakeMonitor

        @staticmethod
        def executeJSONRPC(payload):  # noqa: N802
            return "{}"

    monkeypatch.setattr(service, "IN_KODI", True)
    monkeypatch.setattr(service, "xbmc", _FakeXbmc)
    monkeypatch.setattr(service, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service, "is_player_active", lambda: False)
    monkeypatch.setattr(service, "is_addon_installed", lambda addon_id: True)
    monkeypatch.setattr(
        service,
        "wait_for_pvr_settle",
        lambda *a, **kw: seen_timeouts.append(kw.get("timeout")) or settle_result["val"],
    )
    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kw: reloaded.append(kw) or True)

    service._stop_event.clear()
    # Existing install (provision_created=False) & settled=None: 75s timeout, NEVER reloads
    service._repair_cold_start_pvr(provision_changed=False, provision_created=False, monitor=_FakeMonitor())
    service._repair_cold_start_pvr(provision_changed=True, provision_created=False, monitor=_FakeMonitor())
    assert seen_timeouts == [75.0, 75.0]
    assert reloaded == []

    # Clean Kodi (provision_created=True) & settled=None: 20s timeout, single reload
    service._repair_cold_start_pvr(provision_changed=True, provision_created=True, monitor=_FakeMonitor())
    assert seen_timeouts == [75.0, 75.0, 20.0]
    assert len(reloaded) == 1
    assert reloaded[0]["require_settled"] is False

    # Populated PVR (channel_count >= 50): if PVR already requested our own
    # playlist, never reload (even when the instance XML changed); if it never
    # requested it after the grace, a single reload is allowed.
    reloaded.clear()
    settle_result["val"] = (True, 50)
    monkeypatch.setattr(service, "PVR_PLAYLIST_GRACE_SECONDS", 0.0)
    server_loaded = SimpleNamespace(playlist_request_count=1)
    service._repair_cold_start_pvr(
        provision_changed=False, provision_created=False, monitor=_FakeMonitor(), server=server_loaded
    )
    service._repair_cold_start_pvr(
        provision_changed=True, provision_created=False, monitor=_FakeMonitor(), server=server_loaded
    )
    assert reloaded == []
    server_idle = SimpleNamespace(playlist_request_count=0)
    service._repair_cold_start_pvr(
        provision_changed=False, provision_created=False, monitor=_FakeMonitor(), server=server_idle
    )
    assert len(reloaded) == 1
    service._repair_cold_start_pvr(
        provision_changed=True, provision_created=False, monitor=_FakeMonitor(), server=server_idle
    )
    assert len(reloaded) == 2


def test_ensure_dependencies_provisions_before_enabling_pvr(monkeypatch):
    calls = []
    monkeypatch.setattr(service, "IN_KODI", True)
    monkeypatch.setattr(service, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service, "get_addon_setting", lambda k, d="": d)
    monkeypatch.setattr(service, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(service, "is_addon_installed", lambda aid: True)
    monkeypatch.setattr(service, "set_addon_enabled", lambda aid, en: calls.append(("set_enabled", aid)) or True)
    monkeypatch.setattr(
        service,
        "provision_pvr",
        lambda *a, **kw: calls.append(("provision_pvr",)) or service.ProvisionResult(True, "instance-settings-1.xml", True),
    )
    monkeypatch.setattr(
        service,
        "ensure_pvr_iptvsimple_enabled",
        lambda: calls.append(("ensure_pvr",)) or True,
    )

    res = service._ensure_dependencies_and_settings(18080)
    assert res.created is True
    assert calls.index(("provision_pvr",)) < calls.index(("ensure_pvr",))

