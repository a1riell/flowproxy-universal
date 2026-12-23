"""Regression unit tests for FlowProxy Universal v2.1.1 audit fixes (P0, P1, P2).

100% offline, Python 3.8-3.14 compatible, zero real secrets.
"""

from __future__ import annotations

import base64
import gzip
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock
import xml.etree.ElementTree as ET

import pytest

ADDON_DIR = Path(__file__).resolve().parent.parent
if str(ADDON_DIR) not in sys.path:
    sys.path.insert(0, str(ADDON_DIR))

import default as default_mod
import service as service_mod
from resources.lib import (
    device_profile,
    dgo_resolver,
    flow_cdntoken,
    flow_epg,
    flow_keys,
    flow_proxy,
    http_server,
    kodi_rpc,
    kodi_views,
    magma_resolver,
    prewarm_store,
    pvr_provision,
    snapshot_sync,
    utils,
)
from resources.lib.disney import catalog as disney_catalog
from resources.lib.disney import epg as disney_epg
from resources.lib.disney import resolver as disney_resolver
from resources.lib.disney import session as disney_session


def _make_jwt(claims: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
    pl = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{hdr}.{pl}.sig"


def _make_handler(path: str, *, command: str = "GET", headers=None, body: bytes = b"", resolver=None, server=None):
    cap = SimpleNamespace(status=None, headers={}, header_list=[], body=BytesIO(), writes=[])
    h = object.__new__(http_server.FlowProxyHandler)
    h.path = path
    h.command = command
    h.headers = dict(headers or {"Host": "127.0.0.1:18080"})
    h.server = server or SimpleNamespace(server_port=18080, server_address=("127.0.0.1", 18080))
    h.wfile = cap.body
    h.rfile = BytesIO(body)
    h.close_connection = False
    h.send_response = lambda code, *a, **k: setattr(cap, "status", int(code))

    def _send_hdr(k, v):
        cap.headers[k] = v
        cap.header_list.append((k, v))

    h.send_header = _send_hdr
    h.end_headers = lambda: None
    h._write_body = lambda data: (cap.writes.append(len(data)), cap.body.write(data))[1] or True
    h.resolver = resolver
    h.magma_resolver = None
    return h, cap


# ── F-P0-1 ──────────────────────────────────────────────────────────────────


def test_fp0_1_settings_xml_pvr_refresh_default_120_and_range_30_720():
    root = ET.parse(str(ADDON_DIR / "resources" / "settings.xml")).getroot()
    node = root.find(".//setting[@id='pvr_m3u_refresh_mins']")
    assert node is not None
    assert node.attrib.get("default") == "120"
    assert (node.findtext("default") or "").strip() == "120"
    assert (node.findtext("constraints/minimum") or "").strip() == "30"
    assert (node.findtext("constraints/maximum") or "").strip() == "720"


def test_fp0_1_pvr_provision_strips_default_attr_even_when_text_matches(tmp_path):
    xml_path = tmp_path / "instance-settings-1.xml"
    xml_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<settings version="2">\n'
        '  <setting id="kodi_addon_instance_name">Flow IPTV</setting>\n'
        '  <setting id="m3uPathType" default="true">1</setting>\n'
        '  <setting id="m3uUrl">http://127.0.0.1:18080/playlist.m3u</setting>\n'
        '  <setting id="m3uCache" default="true">true</setting>\n'
        '  <setting id="m3uRefreshMode" default="true">1</setting>\n'
        '  <setting id="m3uRefreshIntervalMins" default="true">120</setting>\n'
        '  <setting id="useInputstreamAdaptiveforHls">false</setting>\n'
        '  <setting id="logoPathType">0</setting>\n'
        '  <setting id="logoFromEpg">0</setting>\n'
        '  <setting id="useLogosLocalPathOnly">false</setting>\n'
        '  <setting id="epgPathType">1</setting>\n'
        '  <setting id="epgUrl">http://127.0.0.1:18080/epg.xml.gz</setting>\n'
        '  <setting id="epgCache">true</setting>\n'
        '</settings>\n',
        encoding="utf-8",
    )
    res1 = pvr_provision.provision_pvr(
        18080, enable_epg=True, disney_auto_refresh=True, settings_dir=tmp_path, kodi_major=21
    )
    assert res1.changed is True
    root = ET.parse(str(xml_path)).getroot()
    for sid in ("m3uPathType", "m3uCache", "m3uRefreshMode", "m3uRefreshIntervalMins"):
        node = root.find(f".//setting[@id='{sid}']")
        assert node is not None
        assert "default" not in node.attrib
    assert root.find(".//setting[@id='m3uRefreshIntervalMins']").text == "120"

    # Second run is strictly idempotent
    res2 = pvr_provision.provision_pvr(
        18080, enable_epg=True, disney_auto_refresh=True, settings_dir=tmp_path, kodi_major=21
    )
    assert res2.changed is False


# ── F-P0-2 ──────────────────────────────────────────────────────────────────


def test_fp0_2_prewarm_epg_guarded_by_resolver_none_and_synthetic_not_persisted(monkeypatch, tmp_path):
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    http_server._clear_epg_gzip_cache()

    # Persist stale prewarm EPG
    prewarm_xml = b'<?xml version="1.0"?><tv><channel id="prewarm"/></tv>'
    assert prewarm_store.save_epg_snapshot(str(tmp_path), prewarm_xml, is_gzip=False) is True

    # With resolver already created, /epg.xml.gz MUST NOT hit _serve_prewarm_epg
    live_xml = b'<?xml version="1.0"?><tv><channel id="live"/></tv>'
    live_gz = gzip.compress(live_xml)
    fake_provider = SimpleNamespace(
        get_epg_stream=lambda compressed=False, stop_event=None, background_sanitize=False: (
            None,
            live_gz if compressed else live_xml,
            '"syn-1"',
            time.time(),
            compressed,
        )
    )
    monkeypatch.setattr(http_server, "get_epg_provider", lambda: fake_provider)

    # Remove epg.xml.gz to prove synthetic EPG is NOT saved back to disk
    (tmp_path / "epg.xml.gz").unlink()

    srv = SimpleNamespace(server_port=18080, server_address=("127.0.0.1", 18080), stop_event=threading.Event())
    fake_resolver = SimpleNamespace(_slug_mappings={})
    h, cap = _make_handler("/epg.xml.gz", resolver=fake_resolver, server=srv)
    h._handle_request()
    assert cap.status == 200
    assert gzip.decompress(cap.body.getvalue()) == live_xml
    assert not (tmp_path / "epg.xml.gz").exists()


def test_fp0_2_download_epg_updates_meta_and_get_epg_stream_never_hashes_gz(monkeypatch, tmp_path):
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(
        flow_epg,
        "get_addon_setting",
        lambda key, default="": "https://epg.example.invalid/guide.xml" if key == "epg_source" else default,
    )
    monkeypatch.setattr(flow_epg.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    (tmp_path / "home").mkdir()

    xml_payload = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n<tv>\n'
        + b"".join(
            f'<programme start="20261206000000 +0000" stop="20261206010000 +0000" channel="c{i}"><title>Programa {i} descripcion unica {i * 7919}</title></programme>\n'.encode("utf-8")
            for i in range(600)
        )
        + b"</tv>\n"
    )

    class _Resp:
        headers = {}

        def __init__(self, payload: bytes):
            self._buf = payload
            self._pos = 0

        def read(self, n=-1):
            if n < 0:
                out, self._pos = self._buf[self._pos:], len(self._buf)
                return out
            out = self._buf[self._pos:self._pos + n]
            self._pos += len(out)
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(flow_epg.urllib.request, "urlopen", lambda req, timeout=20, context=None: _Resp(xml_payload))
    prov = flow_epg.FlowEPGProvider(strip_remote_icons=False)
    assert prov._download_epg_fallback(force=True) == tmp_path / "epg.xml"

    meta = prewarm_store._read_meta(str(tmp_path))
    assert float(meta.get("epg_saved_at") or 0) > 0
    assert meta.get("etag_epg")

    # Even if epg.xml.gz mtime is old, get_epg_stream uses lightweight meta without reading/hashing epg.xml.gz
    gz_path = tmp_path / "epg.xml.gz"
    old_ts = time.time() - (20 * 3600)
    os.utime(gz_path, (old_ts, old_ts))
    os.utime(tmp_path / "epg.xml", (old_ts, old_ts))

    monkeypatch.setattr(prewarm_store, "load_epg_snapshot", lambda *a, **k: pytest.fail("must not call load_epg_snapshot"))
    refreshes = []
    monkeypatch.setattr(prov, "_schedule_epg_refresh", lambda **kw: refreshes.append(kw) or True)
    ext_path, data, etag, _mtime, is_gz = prov.get_epg_stream(compressed=True)
    assert ext_path == gz_path
    assert data is None
    assert is_gz is True
    assert etag
    assert refreshes == []  # fresh according to prewarm_meta.json epg_saved_at


# ── F-P0-3 ──────────────────────────────────────────────────────────────────


def test_fp0_3_pvr_repair_reuses_monitor_without_creating_second_xbmc_monitor(monkeypatch):
    reloaded = []
    passed_monitor = SimpleNamespace(abortRequested=lambda: False, waitForAbort=lambda t=0: False)

    class _ForbiddenMonitor:
        def __init__(self):
            raise AssertionError("Must not instantiate a second xbmc.Monitor() in daemon")

    fake_xbmc = SimpleNamespace(Monitor=_ForbiddenMonitor, executeJSONRPC=lambda p: "{}")
    monkeypatch.setattr(service_mod, "IN_KODI", True)
    monkeypatch.setattr(service_mod, "xbmc", fake_xbmc)
    monkeypatch.setattr(service_mod, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service_mod, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service_mod, "is_player_active", lambda: False)
    monkeypatch.setattr(service_mod, "is_addon_installed", lambda aid: True)
    monkeypatch.setattr(service_mod, "wait_for_pvr_settle", lambda *a, **k: (True, 0))
    monkeypatch.setattr(service_mod, "reload_iptv_simple", lambda **kw: reloaded.append(kw) or True)

    service_mod._stop_event.clear()
    service_mod._repair_cold_start_pvr(provision_changed=False, timeout=1.0, poll_interval=0.05, empty_confirm_samples=1, monitor=passed_monitor)
    assert len(reloaded) == 1
    assert reloaded[0]["monitor"] is not None


def test_fp0_3_reload_iptv_simple_skips_reenable_in_finally_when_aborted(monkeypatch, tmp_path):
    calls = []
    aborted = {"flag": False}

    class _Mon:
        def abortRequested(self):
            return aborted["flag"]

        def waitForAbort(self, t=0):
            return aborted["flag"]

    def _fake_set_enabled(addon_id, enabled):
        calls.append((addon_id, enabled))
        if not enabled:
            aborted["flag"] = True  # Kodi shutdown starts right after disable
        return True

    monkeypatch.setattr(kodi_rpc, "IN_KODI", True)
    monkeypatch.setattr(kodi_rpc, "is_player_active", lambda: False)
    monkeypatch.setattr(kodi_rpc, "is_addon_installed", lambda aid: True)
    monkeypatch.setattr(kodi_rpc, "set_addon_enabled", _fake_set_enabled)
    monkeypatch.setattr(kodi_rpc.fs_utils, "get_kodi_userdata_dir", lambda: tmp_path)
    kodi_rpc.set_abort_event(None)

    ok = kodi_rpc.reload_iptv_simple(monitor=_Mon(), require_settled=False)
    assert ok is False
    # Must NOT have called set_addon_enabled("pvr.iptvsimple", True) during abort teardown!
    assert calls == [("pvr.iptvsimple", False)]


def test_fp0_3_disney_catalog_never_instantiates_xbmc_player_and_clears_refs_on_close(monkeypatch, tmp_path):
    class _ForbiddenPlayer:
        def __init__(self):
            raise AssertionError("Must never instantiate xbmc.Player() inside DisneyCatalogClient")

    monkeypatch.setitem(sys.modules, "xbmc", SimpleNamespace(Player=_ForbiddenPlayer))
    fake_session = SimpleNamespace(is_configured=lambda: False, get_state=lambda: disney_session.AuthState.UNCONFIGURED)

    # Without callback -> safe False fallback, never touches xbmc.Player
    client = disney_catalog.DisneyCatalogClient(session=fake_session, cache_path=tmp_path / "b.json")
    assert client._is_playing() is False

    # With injected atomic callback via is_playing_fn
    flag = {"playing": True}
    client2 = disney_catalog.DisneyCatalogClient(
        session=fake_session,
        cache_path=tmp_path / "b2.json",
        is_playing_fn=lambda: flag["playing"],
    )
    assert client2._is_playing() is True
    flag["playing"] = False
    assert client2._is_playing() is False
    client2.close()
    assert client2._is_playing_fn is None
    assert client2._on_refreshed is None


def test_fp0_3_service_main_loop_samples_playing_via_cond_visibility(monkeypatch):
    state = {"has_media": True}
    monkeypatch.setattr(service_mod, "IN_KODI", True)
    monkeypatch.setattr(
        service_mod,
        "xbmc",
        SimpleNamespace(getCondVisibility=lambda cond: state["has_media"] if cond == "Player.HasMedia" else False),
    )
    assert service_mod._sample_kodi_playing() is True
    assert service_mod.get_cached_is_playing() is True
    state["has_media"] = False
    assert service_mod._sample_kodi_playing() is False
    assert service_mod.get_cached_is_playing() is False


# ── F-P0-4 ──────────────────────────────────────────────────────────────────


def test_fp0_4_logo_responses_always_close_connection(monkeypatch, tmp_path):
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)
    logos_dir = tmp_path / "logos"
    logos_dir.mkdir()
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    (logos_dir / "telefe.img").write_bytes(png)
    http_server._logo_meta_cache.clear()
    http_server._logo_negative_cache.clear()

    resolver = SimpleNamespace(_slug_mappings={"telefe": {}}, local_logos_only=True)

    # 1) 200 hit
    h1, cap1 = _make_handler("/logo/telefe", resolver=resolver)
    h1._handle_request()
    assert cap1.status == 200
    assert h1.close_connection is True
    assert cap1.headers.get("Connection") == "close"
    etag = cap1.headers["ETag"]

    # 2) 304 Not Modified
    h2, cap2 = _make_handler("/logo/telefe", headers={"Host": "127.0.0.1:18080", "If-None-Match": etag}, resolver=resolver)
    h2._handle_request()
    assert cap2.status == 304
    assert h2.close_connection is True
    assert cap2.headers.get("Connection") == "close"

    # 3) 404 Not Found
    h3, cap3 = _make_handler("/logo/missing-slug", resolver=resolver)
    h3._handle_request()
    assert cap3.status == 404
    assert h3.close_connection is True
    assert cap3.headers.get("Connection") == "close"

    # 4) 400 Invalid slug
    h4, cap4 = _make_handler("/logo/bad$$slug", resolver=resolver)
    h4._handle_request()
    assert cap4.status == 400
    assert h4.close_connection is True
    assert cap4.headers.get("Connection") == "close"


def test_fp0_4_busy_response_sets_timeout_and_process_request_waits_for_slot():
    timeouts = []

    class _Sock:
        def __init__(self):
            self.sent = b""
            self.closed = False

        def settimeout(self, val):
            timeouts.append(val)

        def sendall(self, data):
            self.sent += data

        def close(self):
            self.closed = True

    sock = _Sock()
    http_server.ThreadedHTTPServer._send_busy_response(sock)
    assert timeouts == [0.2]
    assert b"503 Service Unavailable" in sock.sent

    # Verify process_request waits up to 0.15s so a slot released at ~0.04s succeeds instead of instant 503
    class _OneSlot(http_server.ThreadedHTTPServer):
        max_workers = 1

    srv = _OneSlot(("127.0.0.1", 0), http_server.FlowProxyHandler)
    try:
        assert srv._worker_slots.acquire(blocking=False) is True
        dispatched = threading.Event()
        srv.process_request_thread = lambda req, addr: dispatched.set()

        def _release_soon():
            time.sleep(0.04)
            srv._worker_slots.release()

        threading.Thread(target=_release_soon, daemon=True).start()
        sock2 = _Sock()
        srv.process_request(sock2, ("127.0.0.1", 55555))
        assert dispatched.wait(timeout=1.0)
        assert b"503" not in sock2.sent
    finally:
        srv.server_close()


# ── F-P0-5 ──────────────────────────────────────────────────────────────────


def test_fp0_5_vault_limits_raised_to_8mib(monkeypatch, tmp_path):
    assert flow_keys.VAULT_MAX_BYTES == 8 * 1024 * 1024
    assert snapshot_sync._MAX_VAULT_BYTES == 8 * 1024 * 1024

    seen_limits = []
    kid = "aa" * 16
    key = "bb" * 16
    payload = json.dumps({"keys": {kid: {"key": key, "name": "CanalBig"}}}).encode("utf-8")

    def _fake_fetch(source, *, max_bytes=0, verify_tls=True, timeout=15.0):
        seen_limits.append(max_bytes)
        return payload

    monkeypatch.setattr(flow_keys, "get_addon_profile_dir", lambda: tmp_path / "profile")
    monkeypatch.setattr(flow_keys, "fetch_external_asset", _fake_fetch)
    monkeypatch.setattr(snapshot_sync, "fetch_external_asset", _fake_fetch)
    v = flow_keys.FlowKeyVault(vault_source="https://example.invalid/vault.json")
    assert v.key_count == 1
    assert seen_limits[-1] == 8 * 1024 * 1024

    cnt, out_path = flow_keys.import_vault_from_source("https://example.invalid/vault.json", target_dir=tmp_path)
    assert cnt == 1 and out_path.is_file()
    assert seen_limits[-1] == 8 * 1024 * 1024


def test_fp0_5_api_clearkey_endpoint_and_default_play_skips_disk_vault(monkeypatch):
    kid = "11" * 16
    key = "22" * 16

    class _FakeVault:
        def get_clearkey_hex_for_channel(self, slug, seed_rel="", channel_id="", canonical_name="", key_id=""):
            return f"{kid}:{key}" if slug == "el-trece" else None

    monkeypatch.setattr(http_server, "get_default_vault", lambda: _FakeVault())
    resolver = SimpleNamespace(_slug_mappings={"el-trece": {"seed_rel": "live/c3eds/ArtearHD/x.mpd", "canonical_name": "El Trece"}})
    h, cap = _make_handler("/api/clearkey/el-trece?channel_id=ArtearHD", resolver=resolver)
    h._handle_request()
    assert cap.status == 200
    doc = json.loads(cap.body.getvalue().decode("utf-8"))
    assert doc["found"] is True
    assert doc["drm_legacy"] == f"org.w3.clearkey|{kid}:{key}"
    assert "Access-Control-Allow-Origin" not in cap.headers

    # Cross-origin blocked
    h_evil, cap_evil = _make_handler(
        "/api/clearkey/el-trece",
        headers={"Host": "127.0.0.1:18080", "Origin": "https://evil.example"},
        resolver=resolver,
    )
    h_evil._handle_request()
    assert cap_evil.status == 403

    # Verify default.py play_channel queries /api/clearkey/{slug} and NEVER calls get_default_vault() on hit
    props = {}

    class _LI:
        def __init__(self, label="", offscreen=False):
            self.label = label

        def setPath(self, p):
            pass

        def setProperty(self, k, v):
            props[k] = v

        def setArt(self, a):
            pass

        def getVideoInfoTag(self):
            return None

    monkeypatch.setattr(default_mod, "xbmcplugin", MagicMock())
    monkeypatch.setattr(default_mod, "xbmcgui", SimpleNamespace(ListItem=_LI))
    monkeypatch.setattr(
        default_mod,
        "_find_channel",
        lambda src, sl: {
            "slug": "el-trece",
            "name": "El Trece",
            "group": "[01] AIRE",
            "source": "flow",
            "play_url": "http://127.0.0.1:18080/kodi/live/el-trece.mpd",
            "manifest_kind": "mpd",
            "channel_id": "ArtearHD",
        },
    )
    monkeypatch.setattr(
        default_mod,
        "_http_json",
        lambda method, path, timeout=8.0: {"slug": "el-trece", "drm_legacy": f"org.w3.clearkey|{kid}:{key}", "found": True}
        if path.startswith("/api/clearkey/el-trece")
        else None,
    )
    monkeypatch.setattr(flow_keys, "get_default_vault", lambda: pytest.fail("must not parse vault from disk when proxy responded"))
    monkeypatch.setattr(kodi_views, "kodi_major_version", lambda: 21)

    default_mod.play_channel("flow", "el-trece")
    assert props["inputstream.adaptive.drm_legacy"] == f"org.w3.clearkey|{kid}:{key}"


# ── F-P1-1 ──────────────────────────────────────────────────────────────────


def test_fp1_1_dgo_snapshot_reader_sync_bypasses_circuit_and_expired_token_aborts(monkeypatch, tmp_path):
    now = int(time.time())
    expired_tok = _make_jwt({"exp": now - 600})
    fresh_tok = _make_jwt({"exp": now + 7200})
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": expired_tok, "exp": now - 600, "device_id": "d1"}),
        encoding="utf-8",
    )

    pool_calls = []

    class _Pool:
        def request(self, method, url, **kw):
            pool_calls.append((method, url))
            return SimpleNamespace(status=200, body=b"{}", headers={})

        def close(self):
            pass

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_Pool())
    # Open transient circuit breaker
    res._trip_transient("authorizer_http_401")
    assert res._circuit_state()[0] is True

    # 1) When remote snapshot still has no newer token, _ensure_session MUST raise and NEVER call Authorizer
    monkeypatch.setattr(dgo_resolver, "get_addon_setting", lambda k, d="": "https://example.invalid/dgo.dat" if k == "dgo_session_source" else d)
    sync_calls = []
    monkeypatch.setattr(dgo_resolver, "sync_dgo_session_snapshot", lambda *a, **k: sync_calls.append(True) or False)
    with pytest.raises(RuntimeError, match="expirada"):
        res._ensure_session()
    assert sync_calls == [True]  # Circuit did NOT block snapshot_reader ETag pull!
    assert pool_calls == []  # Expired token was NEVER sent to Authorizer!

    # 2) When remote snapshot delivers a fresh token, sync recovers and clears circuit!
    def _deliver_fresh(pdir, src, **kw):
        (Path(pdir) / "dgo_session.json").write_text(
            json.dumps({"id_token": fresh_tok, "exp": now + 7200, "device_id": "d1"}),
            encoding="utf-8",
        )
        return True

    monkeypatch.setattr(dgo_resolver, "sync_dgo_session_snapshot", _deliver_fresh)
    sess = res._ensure_session()
    assert sess["id_token"] == fresh_tok
    assert res._circuit_state()[0] is False


# ── F-P1-2 ──────────────────────────────────────────────────────────────────


def test_fp1_2_dgo_get_manifest_parses_xml_only_once(monkeypatch, tmp_path):
    now = int(time.time())
    kid = "11223344556677889900aabbccddeeff"
    (tmp_path / "dgo_keys_vault.json").write_text(
        json.dumps({"version": 1, "keys": {kid: {"key": "22" * 16, "slug": "tyc-sports"}}}),
        encoding="utf-8",
    )
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_jwt({"exp": now + 7200}), "exp": now + 7200, "device_id": "d1"}),
        encoding="utf-8",
    )
    mpd = (
        f'<?xml version="1.0"?>'
        f'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="dynamic" minimumUpdatePeriod="PT2S">'
        f'<Period id="1"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="{kid}"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        f'<SegmentTemplate media="s_$Number$.m4s" initialization="i.mp4"/>'
        f'</AdaptationSet></Period></MPD>'
    ).encode("utf-8")

    class _Pool:
        def request(self, method, url, **kw):
            if "authorizer" in url:
                return SimpleNamespace(
                    status=200,
                    headers={},
                    body=json.dumps({"manifest": {"dash": {"primary": "https://cdn.example.invalid/live.mpd?hdnts=exp=9999999999"}}}).encode(),
                )
            return SimpleNamespace(status=200, headers={}, body=mpd, final_url=url)

        def close(self):
            pass

    parse_count = {"n": 0}
    real_fromstring = dgo_resolver.ET.fromstring

    def _counting_fromstring(data):
        parse_count["n"] += 1
        return real_fromstring(data)

    monkeypatch.setattr(dgo_resolver.ET, "fromstring", _counting_fromstring)
    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_Pool())
    out = res.get_manifest("tyc-sports", prefer_clearkey=True)
    assert parse_count["n"] == 1
    assert dgo_resolver.CLEARKEY_SCHEME_ID.encode() in out


# ── F-P1-3 ──────────────────────────────────────────────────────────────────


def test_fp1_3_dgo_renew_noop_returns_false_and_maintenance_invalidates_only_on_keys(monkeypatch, tmp_path):
    now = int(time.time())
    valid_tok = _make_jwt({"exp": now + 100000})
    (tmp_path / "dgo_device_credentials.json").write_text(
        json.dumps({"id_token": valid_tok, "refresh_token": "rt1", "device_id": "d1", "exp": now + 100000}),
        encoding="utf-8",
    )
    pool = SimpleNamespace(request=lambda *a, **k: pytest.fail("must not hit network"), close=lambda: None)
    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=pool)
    assert res.renew_device_session(force=False) is False

    invalidations = []
    monkeypatch.setattr(service_mod, "_is_bool_setting", lambda k, default=True: True if k == "enable_dgo_backup" else default)
    monkeypatch.setattr(http_server.FlowProxyHandler, "get_dgo_resolver", classmethod(lambda cls: fake_dgo))
    monkeypatch.setattr(prewarm_store, "invalidate_playlist_snapshot", lambda p: invalidations.append(p))

    # Session sync only (keys=False) -> MUST NOT invalidate playlist
    fake_dgo = SimpleNamespace(
        get_role=lambda: "device_owner",
        renew_device_session=lambda force=False: False,
        sync_remote_snapshots=lambda force=False: {"session": True, "keys": False},
    )
    service_mod._dgo_maint_inflight.acquire(blocking=False)
    service_mod._run_dgo_maintenance()
    assert invalidations == []

    # Keys updated (keys=True) -> MUST invalidate playlist
    fake_dgo.sync_remote_snapshots = lambda force=False: {"session": False, "keys": True}
    service_mod._dgo_maint_inflight.acquire(blocking=False)
    service_mod._run_dgo_maintenance()
    assert len(invalidations) == 1


# ── F-P1-4 ──────────────────────────────────────────────────────────────────


def test_fp1_4_flow_channel_cache_max_ttl_is_300s():
    assert flow_proxy._CHANNEL_CACHE_MAX_TTL_SECONDS == 300.0


# ── F-P1-5 ──────────────────────────────────────────────────────────────────


def test_fp1_5_session_mtime_does_not_invalidate_playlist_or_dgo_state_version(tmp_path):
    # Pre-create all 3 session files before saving snapshot
    for fname in (prewarm_store.DISNEY_SESSION_NAME, prewarm_store.DGO_SESSION_NAME, prewarm_store.DGO_DEVICE_CREDS_NAME):
        (tmp_path / fname).write_text("{}", encoding="utf-8")

    m3u = b"#EXTM3U\nhttp://127.0.0.1:18080/kodi/live/tyc.mpd\n"
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), m3u, 18080, channel_count=1, fsync=False) is True

    # Touch mtime on session files -> snapshot MUST remain valid!
    future = time.time() + 120.0
    for fname in (prewarm_store.DISNEY_SESSION_NAME, prewarm_store.DGO_SESSION_NAME, prewarm_store.DGO_DEVICE_CREDS_NAME):
        os.utime(tmp_path / fname, (future, future))
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is not None

    # DGO get_state_version must NOT change when dgo_session.json mtime changes
    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=SimpleNamespace(close=lambda: None))
    v1 = res.get_state_version()
    (tmp_path / "dgo_session.json").write_text('{"id_token":"rot"}', encoding="utf-8")
    os.utime(tmp_path / "dgo_session.json", (future + 5, future + 5))
    v2 = res.get_state_version()
    assert v1 == v2

    # Deleting a session file (existence flip True -> False) DOES invalidate snapshot
    (tmp_path / prewarm_store.DISNEY_SESSION_NAME).unlink()
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is None


# ── F-P1-6 ──────────────────────────────────────────────────────────────────


def test_fp1_6_epg_disk_gz_streams_without_ram_cache_and_clears_on_cache_clear(monkeypatch, tmp_path):
    xml = b'<?xml version="1.0"?><tv><channel id="1"/></tv>'
    gz_file = tmp_path / "epg.xml.gz"
    gz_file.write_bytes(gzip.compress(xml))
    http_server._clear_epg_gzip_cache()
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(
        http_server,
        "get_epg_provider",
        lambda: SimpleNamespace(
            get_epg_stream=lambda compressed=False, stop_event=None, background_sanitize=False: (
                gz_file, None, '"disk-1"', gz_file.stat().st_mtime, True
            )
        ),
    )

    h, cap = _make_handler("/epg.xml.gz", resolver=SimpleNamespace(_slug_mappings={}))
    h._handle_request()
    assert cap.status == 200
    assert gzip.decompress(cap.body.getvalue()) == xml
    # Must NOT have populated _epg_gzip_cache when streaming from disk!
    assert http_server._epg_gzip_cache is None

    # Populate synthetic cache and confirm /api/cache/clear wipes it
    http_server._epg_gzip_cache = ("k", 1, b"gz")
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)
    h2, cap2 = _make_handler("/api/cache/clear", command="POST", headers={"Host": "127.0.0.1:18080", "Content-Length": "0"}, resolver=SimpleNamespace(_channel_cache={}))
    h2.do_POST()
    assert cap2.status == 200
    assert http_server._epg_gzip_cache is None


# ── F-P1-7 ──────────────────────────────────────────────────────────────────


def test_fp1_7_cdntoken_no_lock_during_https_bounded_read_close_and_reload_pull(monkeypatch, tmp_path):
    cred_path = tmp_path / "flow_credentials.json"
    cred_path.write_text(
        json.dumps({"userDeviceToken": "udt1", "profile": "p1", "deviceInfo": {"type": "web"}}),
        encoding="utf-8",
    )
    jwt1 = _make_jwt({"exp": time.time() + 7200})
    read_args = []
    closed_flags = []
    status_nonblocking = {"ok": False}

    class _Resp:
        status = 200
        headers = {}

        def __init__(self, body: bytes):
            self._body = body

        def read(self, n):
            read_args.append(n)
            return self._body[:n]

        def close(self):
            closed_flags.append(True)

    entered = threading.Event()
    release = threading.Event()

    def _opener(req, timeout=10.0):
        entered.set()
        release.wait(timeout=3.0)
        return _Resp(json.dumps({"tokens": {"session": jwt1}}).encode("utf-8"))

    mgr = flow_cdntoken.FlowCdnTokenManager(credentials_path=cred_path, opener=_opener)

    def _bg():
        mgr.get_session_jwt(force_refresh=True)

    t = threading.Thread(target=_bg, daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)
    # get_status() MUST acquire _lock immediately even while HTTPS POST is in flight!
    t0 = time.monotonic()
    st = mgr.get_status()
    assert (time.monotonic() - t0) < 0.2
    status_nonblocking["ok"] = st["configured"]
    release.set()
    t.join(timeout=2.0)

    assert status_nonblocking["ok"] is True
    assert read_args == [flow_cdntoken._MAX_RESPONSE_BYTES]
    assert closed_flags == [True]

    # reload() must call refresh_credentials_from_source(force=True) when configured
    pulls = []
    monkeypatch.setattr(flow_cdntoken, "get_addon_setting", lambda k, d="": "https://example.invalid/f.dat" if k == "flow_credentials_source" else d)
    monkeypatch.setattr(mgr, "refresh_credentials_from_source", lambda force=False: pulls.append(force) or True)
    assert mgr.reload() is True
    assert pulls == [True]


def test_fp1_7_flow_proxy_403_is_per_slug_while_429_is_global(monkeypatch):
    res = flow_proxy.FlowProxyResolver(
        cache_ttl_seconds=600.0, prefer_fhd_wl=False, cdntoken_provider=lambda u: None
    )
    res._slug_mappings = {
        "ch-a": {"seed_rel": "live/c1/SA_Live_dash_enc/ch_a.mpd"},
        "ch-b": {"seed_rel": "live/c2/SA_Live_dash_enc/ch_b.mpd"},
    }
    responses = [
        utils.HttpResponse(403, {}, b""),
        utils.HttpResponse(302, {"Location": "https://cdn.example.invalid/live/c2/SA_Live_dash_enc/ch_b.mpd"}, b""),
        utils.HttpResponse(429, {}, b""),
    ]
    res._http_pool = SimpleNamespace(request=lambda *a, **k: responses.pop(0))

    # 403 on ch-a blocks ch-a ONLY; ch-b still resolves!
    with pytest.raises(RuntimeError):
        res.resolve_stream("ch-a")
    with pytest.raises(RuntimeError, match="Cooldown"):
        res.resolve_stream("ch-a")
    assert res.resolve_stream("ch-b").endswith("/ch_b.mpd")

    # 429 triggers global backoff
    res._channel_cache.clear()
    with pytest.raises(RuntimeError):
        res.resolve_stream("ch-b")
    assert res._seed_backoff_until > time.monotonic()


# ── F-P1-8 ──────────────────────────────────────────────────────────────────


def test_fp1_8_disney_coordinator_managed_role_shared_pool_and_auto_resolution(monkeypatch, tmp_path):
    doc = {"access_token": _make_jwt({"exp": time.time() + 7200}), "expires_at": time.time() + 7200, "token_generation": 5}
    src = tmp_path / "remote.json"
    src.write_text(json.dumps(doc), encoding="utf-8")
    assert snapshot_sync.sync_disney_session_snapshot(tmp_path, str(src)) is True
    saved = json.loads((tmp_path / "disney_session.json").read_text(encoding="utf-8"))
    assert saved["coordinator_managed"] is True

    monkeypatch.setattr(
        disney_resolver,
        "get_addon_setting",
        lambda k, d="": "snapshot_reader" if k == "disney_session_role" else ("auto" if k == "disney_max_resolution" else d),
    )
    fac = disney_resolver.DisneyResolver()
    try:
        assert fac.session_manager.role == "snapshot_reader"
        assert fac.max_resolution == "auto"
        # Single shared HttpKeepAlivePool across session, catalog, stream_resolver
        assert fac.session_manager._pool is fac._shared_pool
        assert fac.catalog_client._pool is fac._shared_pool
        assert fac.stream_resolver.http_pool is fac._shared_pool
    finally:
        fac.close()


def test_fp1_8_disney_session_https_snapshot_fetch_outside_cond(monkeypatch, tmp_path):
    entered = threading.Event()
    release = threading.Event()
    payload = json.dumps({"access_token": _make_jwt({"exp": time.time() + 3600}), "expires_at": time.time() + 3600}).encode()

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return payload

    def _slow_urlopen(req, timeout=15.0):
        entered.set()
        release.wait(timeout=3.0)
        return _Resp()

    monkeypatch.setattr(disney_session.urllib.request, "urlopen", _slow_urlopen)
    mgr = disney_session.DisneySessionManager(
        session_path=tmp_path / "disney_session.json",
        role=disney_session.SESSION_ROLE_SNAPSHOT_READER,
        session_source="https://coord.example.invalid/snap.json",
        target_dir=tmp_path,
    )
    t = threading.Thread(target=mgr.get_access_token_snapshot, daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)
    # _cond MUST NOT be held while urlopen is blocking!
    acquired = mgr._cond.acquire(blocking=False)
    try:
        assert acquired is True
    finally:
        if acquired:
            mgr._cond.release()
        release.set()
        t.join(timeout=2.0)


# ── F-P1-9 ──────────────────────────────────────────────────────────────────


def test_fp1_9_api_channels_dgo_hls_headers_and_single_clearkey_load(monkeypatch, tmp_path):
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda: True)
    monkeypatch.setattr(http_server, "_dgo_widevine_fallback_enabled", lambda: True)
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(utils, "get_addon_setting", lambda k, d="": "false" if k == "magma_enabled" else d)

    load_calls = {"n": 0}
    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=SimpleNamespace(close=lambda: None))
    orig_load = res._load_vault

    def _counting_load():
        load_calls["n"] += 1
        return orig_load()

    res._load_vault = _counting_load
    monkeypatch.setattr(http_server.FlowProxyHandler, "get_dgo_resolver", classmethod(lambda cls: res))

    h, cap = _make_handler("/api/channels?source=dgo", resolver=SimpleNamespace(_slug_mappings={}))
    h._handle_request()
    assert cap.status == 200
    channels = json.loads(cap.body.getvalue().decode("utf-8"))["channels"]
    hls_channels = [c for c in channels if c["manifest_kind"] == "hls"]
    assert len(hls_channels) >= 10
    assert all(c.get("stream_headers") == http_server._DGO_STREAM_HEADERS for c in hls_channels)
    assert all(c.get("manifest_headers") == http_server._DGO_STREAM_HEADERS for c in hls_channels)
    assert load_calls["n"] == 1  # Vault loaded ONCE across all 107 DGO channels!


def test_fp1_9_dgo_resolve_stream_single_flight_concurrent_slug(tmp_path):
    now = int(time.time())
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_jwt({"exp": now + 7200}), "exp": now + 7200, "device_id": "d1"}),
        encoding="utf-8",
    )
    entered = threading.Event()
    release = threading.Event()
    auth_calls = {"n": 0}
    auth_lock = threading.Lock()

    class _Pool:
        def request(self, method, url, **kw):
            with auth_lock:
                auth_calls["n"] += 1
            entered.set()
            release.wait(timeout=3.0)
            return SimpleNamespace(
                status=200,
                headers={},
                body=json.dumps({"manifest": {"dash": {"primary": "https://cdn.example.invalid/live.mpd?hdnts=exp=9999999999"}}}).encode(),
            )

        def close(self):
            pass

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_Pool())
    barrier = threading.Barrier(4)
    results = []
    errors = []

    def _w():
        barrier.wait(timeout=3.0)
        try:
            results.append(res.resolve_stream_url("tyc-sports", manifest_type="dash"))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_w, daemon=True) for _ in range(4)]
    for t in threads:
        t.start()
    assert entered.wait(timeout=3.0)
    time.sleep(0.05)
    release.set()
    for t in threads:
        t.join(timeout=3.0)
    assert errors == []
    assert len(results) == 4
    assert auth_calls["n"] == 1


def test_fp0_5_and_fp1_11_warmup_refreshes_drm_and_sanitizes_epg(monkeypatch):
    drm_calls = []
    sanitize_calls = []
    service_mod._stop_event.clear()
    monkeypatch.setattr(service_mod, "get_device_profile", lambda: SimpleNamespace(tier="light", subprofile="light_linux"))
    monkeypatch.setattr(service_mod, "_is_bool_setting", lambda k, default=True: False)
    monkeypatch.setattr(service_mod, "_refresh_drm_capabilities_cache", lambda vault_keys=None: drm_calls.append(vault_keys))
    monkeypatch.setattr(http_server.FlowProxyHandler, "get_resolver", classmethod(lambda cls: SimpleNamespace(_slug_mappings={})))
    monkeypatch.setattr(flow_keys, "get_default_vault", lambda: SimpleNamespace(load=lambda: 42))
    monkeypatch.setattr(flow_epg, "get_epg_provider", lambda: SimpleNamespace(_maybe_sanitize_existing_epg_once=lambda: sanitize_calls.append(True)))
    monkeypatch.setattr(service_mod, "disney_active", lambda force=False: False)

    service_mod._warmup()
    assert drm_calls == [42]
    assert sanitize_calls == [True]


def test_fp1_9_dgo_hot_enable_immediate_tick_and_magma_disabled_in_m3u(monkeypatch):
    # Hot-enabling enable_dgo_backup triggers immediate tick without waiting 30 min,
    # and disabled DGO backs off 15s without polling xbmcaddon.Addon() every 2s.
    started = []
    poll_calls = []
    dgo_flag = {"val": False}
    monkeypatch.setattr(service_mod, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service_mod, "_dgo_was_enabled", False)

    def _fake_bool_setting(k, default=True):
        if k == "enable_dgo_backup":
            poll_calls.append(True)
            return dgo_flag["val"]
        return default

    monkeypatch.setattr(service_mod, "_is_bool_setting", _fake_bool_setting)
    nxt = service_mod._tick_dgo_maintenance(100.0, 100.0)
    assert nxt == 115.0
    assert len(poll_calls) == 1

    # Within the 15s backoff window, _is_bool_setting is NOT polled again
    nxt_mid = service_mod._tick_dgo_maintenance(104.0, nxt)
    assert nxt_mid == 115.0
    assert len(poll_calls) == 1

    # Flip enable_dgo_backup -> True and reach next_check -> triggers immediate tick
    dgo_flag["val"] = True

    class _FakeThread:
        def __init__(self, target=None, **kw):
            self._t = target

        def start(self):
            started.append(self._t)
            service_mod._dgo_maint_inflight.release()

    monkeypatch.setattr(service_mod.threading, "Thread", _FakeThread)
    nxt2 = service_mod._tick_dgo_maintenance(115.0, nxt_mid)
    assert len(started) == 1
    assert nxt2 > 115.0

    # magma_enabled=false respected in _serve_m3u and re-read in magma.reload()
    state = {"magma": "true"}
    monkeypatch.setattr(magma_resolver, "get_addon_setting", lambda k, d="": state["magma"] if k == "magma_enabled" else d)
    monkeypatch.setattr(utils, "get_addon_setting", lambda k, d="": state["magma"] if k == "magma_enabled" else d)
    magma = magma_resolver.MagmaResolver(http_pool=SimpleNamespace(close=lambda: None))
    assert len(magma.get_channels()) == 53
    state["magma"] = "false"
    magma.reload()
    assert magma.enabled is False
    assert magma.get_channels() == {}

    http_server._clear_m3u_cache()
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda: False)
    h, cap = _make_handler("/playlist.m3u", resolver=SimpleNamespace(_slug_mappings={}, _mappings_version=1, local_logos_only=False))
    h.magma_resolver = magma
    h._serve_m3u()
    assert b"[17] MAGMA" not in cap.body.getvalue()


def test_fp1_9_epg_refresh_settings_called_on_sync(monkeypatch, tmp_path):
    state = {"enable_epg": "true", "epg_source": ""}
    monkeypatch.setattr(flow_epg, "get_addon_setting", lambda k, d="": state.get(k, d))
    prov = flow_epg.FlowEPGProvider(strip_remote_icons=False)
    assert prov.enabled is True
    state["enable_epg"] = "false"
    prov.refresh_settings()
    assert prov.enabled is False

    refreshed = []
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda: False)
    monkeypatch.setattr(http_server, "get_default_vault", lambda: SimpleNamespace(load=lambda force=False: 0))
    monkeypatch.setattr(
        http_server,
        "get_epg_provider",
        lambda: SimpleNamespace(
            refresh_settings=lambda: refreshed.append(True),
            _schedule_epg_refresh=lambda force=False: True,
        ),
    )
    h, cap = _make_handler("/sync", command="POST", headers={"Host": "127.0.0.1:18080", "Content-Length": "0"}, resolver=SimpleNamespace(_slug_mappings={}))
    h.magma_resolver = SimpleNamespace(reload=lambda: 0, get_channels=lambda: {})
    h.do_POST()
    assert cap.status == 200
    assert refreshed == [True]


# ── F-P1-10 ─────────────────────────────────────────────────────────────────


def test_fp1_10_kodi19_translates_drm_legacy_to_license_type_and_key_with_manual_osd(monkeypatch):
    class _Item:
        def __init__(self):
            self.props = {}

        def setProperty(self, k, v):
            self.props[k] = v

    monkeypatch.setattr(kodi_views, "kodi_major_version", lambda: 19)
    it19 = _Item()
    kodi_views.configure_live_inputstream(it19, manifest_kind="mpd", drm_legacy="org.w3.clearkey|0011:2233")
    assert it19.props["inputstream.adaptive.license_type"] == "org.w3.clearkey"
    assert it19.props["inputstream.adaptive.license_key"] == "0011:2233"
    assert "inputstream.adaptive.drm_legacy" not in it19.props
    assert it19.props["inputstream.adaptive.stream_selection_type"] == "manual-osd"

    monkeypatch.setattr(kodi_views, "kodi_major_version", lambda: 21)
    it21 = _Item()
    kodi_views.configure_live_inputstream(it21, manifest_kind="mpd", drm_legacy="org.w3.clearkey|0011:2233")
    assert it21.props["inputstream.adaptive.drm_legacy"] == "org.w3.clearkey|0011:2233"
    assert it21.props["inputstream.adaptive.stream_selection_type"] == "manual-osd"


# ── F-P1-11 ─────────────────────────────────────────────────────────────────


def test_fp1_11_shutdown_cleans_all_run_server_sets_ready_and_watchdog_rate_limited(monkeypatch):
    assert service_mod.SHUTDOWN_JOIN_TIMEOUT == 0.6

    # run_server always sets ready_event even on bind failure
    monkeypatch.setattr(service_mod, "create_flow_server", lambda port: (_ for _ in ()).throw(OSError("bind fail")))
    ev = threading.Event()
    service_mod.run_server(18080, ev)
    assert ev.is_set()

    # Watchdog rate-limits dead server warnings
    warns = []
    monkeypatch.setattr(service_mod, "log_warn", lambda msg: warns.append(msg))
    monkeypatch.setattr(service_mod, "_server_thread", SimpleNamespace(is_alive=lambda: False))
    service_mod._stop_event.clear()
    service_mod._WATCHDOG_STATE.update({"heartbeat": 100.0, "stalls": 0, "last_dead_log": 0.0})
    assert service_mod._watchdog_tick(102.0) is False
    assert service_mod._watchdog_tick(104.0) is False
    assert service_mod._watchdog_tick(106.0) is False
    dead_warns = [w for w in warns if "no está vivo" in w]
    assert len(dead_warns) == 1
    assert service_mod._watchdog_tick(126.0) is False
    assert service_mod._watchdog_tick(146.0) is False
    assert service_mod._watchdog_tick(165.0) is False
    dead_warns = [w for w in warns if "no está vivo" in w]
    assert len(dead_warns) == 2

    # shutdown_server closes magma_resolver, clears caches and resets FlowProxyHandler.resolver
    magma_closed = []
    http_server.FlowProxyHandler.magma_resolver = SimpleNamespace(close=lambda: magma_closed.append(True))
    http_server.FlowProxyHandler.resolver = SimpleNamespace(_http_pool=SimpleNamespace(close=lambda: None))
    http_server._epg_gzip_cache = ("e", 1, b"x")
    service_mod._current_httpd = None
    service_mod.shutdown_server()
    service_mod._stop_event.clear()
    assert magma_closed == [True]
    assert http_server.FlowProxyHandler.magma_resolver is None
    assert http_server.FlowProxyHandler.resolver is None
    assert http_server._epg_gzip_cache is None


# ── P2 ──────────────────────────────────────────────────────────────────────


def test_p2_keepalive_pool_purges_all_hosts_and_ssl_ctx_cached():
    ctx1 = utils.create_verified_ssl_context()
    ctx2 = utils.create_verified_ssl_context()
    assert ctx1 is ctx2

    pool = utils.HttpKeepAlivePool(idle_ttl=10.0, max_hosts=4, max_per_host=2)
    closed = []

    class _FakeConn:
        def __init__(self, name):
            self.name = name
            self.sock = object()

        def close(self):
            closed.append(self.name)

    old_ts = time.monotonic() - 100.0
    pool._pool[("https", "host-a.invalid", 443)] = [(_FakeConn("a-old"), old_ts)]
    pool._release(("https", "host-b.invalid", 443), _FakeConn("b-fresh"))
    assert "a-old" in closed
    assert ("https", "host-a.invalid", 443) not in pool._pool
    assert ("https", "host-b.invalid", 443) in pool._pool


def test_p2_iso_fractional_seconds_normalized_for_py38_to_310():
    assert utils.normalize_iso_timestamp("2026-12-06T10:20:30.5Z") == "2026-12-06T10:20:30.500000+00:00"
    assert utils.normalize_iso_timestamp("2026-12-06T10:20:30.123456789Z") == "2026-12-06T10:20:30.123456+00:00"
    assert dgo_resolver._parse_dt("2026-12-06T10:20:30.5Z") is not None
    assert snapshot_sync._parse_captured_ts("2026-12-06T10:20:30.12345Z") > 0
    assert disney_catalog._parse_iso("2026-12-06T10:20:30.7Z") is not None
    assert disney_epg.parse_iso_utc("2026-12-06T10:20:30.1234567Z") is not None


def test_p2_invalid_content_length_400_single_connection_close_and_status_dgo_aligned(monkeypatch):
    for route in ("/sync", "/api/cache/clear"):
        h, cap = _make_handler(
            route,
            command="POST",
            headers={"Host": "127.0.0.1:18080", "Content-Length": "not-a-number"},
            resolver=SimpleNamespace(),
        )
        h.do_POST()
        assert cap.status == 400

    # _send_epg_headers emits Connection: close exactly once when content_length is None
    h_epg, cap_epg = _make_handler("/epg.xml")
    h_epg._send_epg_headers(False, '"e1"', time.time(), None)
    conn_hdrs = [v for k, v in cap_epg.header_list if k.lower() == "connection"]
    assert conn_hdrs == ["close"]

    # build_status_text includes DGO count aligned with /status
    monkeypatch.setattr(
        default_mod,
        "_http_json",
        lambda m, p, timeout=8.0: {
            "service": "service.iptv.flowproxy",
            "version": "2.1.1",
            "port": 18080,
            "profile": {"tier": "light", "mode_source": "auto"},
            "drm": {"widevine_level": "L1", "clearkey_available": True, "vault_keys": 100, "vault_slugs": 90},
            "counts": {"flow": 360, "magma": 51, "disney_linear": 4, "disney_events": 2, "dgo": 107, "total": 524},
            "flow_auth": {"configured": True, "has_session": True},
            "epg": {"source_kind": "disk", "age_seconds": 600, "fresh": True},
            "disney": {"active": True, "state": "READY", "role": "snapshot_reader", "bindings_count": 6},
            "dgo": {"enabled": True, "session_valid": True, "role": "snapshot_reader", "channels": 107},
            "toggles": {},
        },
    )
    txt = default_mod.build_status_text()
    assert "DGO: 107" in txt
    assert "Total: 524" in txt


def test_r92_live_gist_etag_isolated_per_fragment_and_hydrates_missing_target(tmp_path, monkeypatch):
    snapshot_sync.clear_etag_cache()
    seen_if_none_match = []
    gist_payload = {
        "files": {
            "dgo_session_public.dat": {
                "content": json.dumps({"id_token": "tok-1", "token_generation": 2, "exp": 2000000000}),
                "truncated": False,
            },
            "dgo_keys_vault.dat": {
                "content": json.dumps({"updated_at": "2026-12-06T12:00:00Z", "keys": {"a" * 32: "b" * 32}}),
                "truncated": False,
            },
        }
    }

    class _FakeResp:
        status = 200
        headers = {"ETag": '"gist-etag-1"'}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return json.dumps(gist_payload).encode("utf-8")

    def fake_urlopen(req, timeout=15.0, context=None):
        seen_if_none_match.append(req.headers.get("If-none-match"))
        if req.headers.get("If-none-match") == '"gist-etag-1"':
            import urllib.error as ue
            raise ue.HTTPError(req.full_url, 304, "Not Modified", {}, None)
        return _FakeResp()

    monkeypatch.setattr(snapshot_sync.urllib.request, "urlopen", fake_urlopen)
    base = "https://api.github.com/gists/00000000000000000000000000000000"

    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, f"{base}#dgo_session_public.dat") is True
    # Second fragment on the SAME Gist must NOT get a spurious 304 from the first fragment's ETag
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, f"{base}#dgo_keys_vault.dat") is True
    assert (tmp_path / "dgo_session.json").is_file()
    assert (tmp_path / "dgo_keys_vault.json").is_file()
    # Both initial pulls had no local file -> no If-None-Match sent
    assert seen_if_none_match == [None, None]
    # Now with files present, ETag works independently on subsequent pulls
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, f"{base}#dgo_session_public.dat") is False
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, f"{base}#dgo_keys_vault.dat") is False
    # If vault file is deleted, missing file bypasses ETag and re-hydrates
    (tmp_path / "dgo_keys_vault.json").unlink()
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, f"{base}#dgo_keys_vault.dat") is True
    assert (tmp_path / "dgo_keys_vault.json").is_file()


def test_v212_fhd_wl_probe_rejects_on_init_403_and_falls_back_to_base_enc():
    mpd_1080 = (
        b'<?xml version="1.0"?>'
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">'
        b'<Period>'
        b'<AdaptationSet mimeType="audio/mp4">'
        b'<SegmentTemplate initialization="TyCSport-$RepresentationID$-init.mp4"/>'
        b'<Representation id="mp4a_145200_spa=20000" bandwidth="145200"/>'
        b'</AdaptationSet>'
        b'<AdaptationSet mimeType="video/mp4">'
        b'<SegmentTemplate initialization="TyCSport-$RepresentationID$-scale=30000-init.mp4"/>'
        b'<Representation id="avc1_4999936=10013" width="1920" height="1080" bandwidth="4999936"/>'
        b'</AdaptationSet>'
        b'</Period></MPD>'
    )

    class _Pool:
        def __init__(self, init_status, init_body=b"ftypiso5"):
            self.init_status = init_status
            self.init_body = init_body
            self.calls = []

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            if method == "HEAD":
                return SimpleNamespace(
                    status=302,
                    headers={"Location": "https://edge-mix02-mus.cvattv.com.ar/tok_x/live/c7eds/TyCSport/SA_Live_dash_enc/TyCSport.mpd"},
                    body=b"",
                )
            if url.endswith(".mpd"):
                return SimpleNamespace(status=206, headers={}, body=mpd_1080)
            return SimpleNamespace(status=self.init_status, headers={}, body=self.init_body)

    # Case 1: CDN gives 200/206 on _wl MPD but 403 on video init.mp4 -> MUST fall back to SA_Live_dash_enc/
    resolver = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True, cdntoken_provider=lambda u: "tok")
    resolver._slug_mappings = {"tyc-sports": {"seed_rel": "live/c7eds/TyCSport/SA_Live_dash_enc/TyCSport.mpd"}}
    pool_403 = _Pool(init_status=403, init_body=b"Forbidden")
    resolver._http_pool = pool_403
    resolved = resolver.resolve_stream("tyc-sports")
    assert "/SA_Live_dash_enc/" in resolved
    assert "/SA_Live_dash_enc_wl/" not in resolved
    # Must have probed the video init segment specifically
    assert any("avc1_4999936=10013" in url and url.endswith("-init.mp4") for _, url, _ in pool_403.calls)

    # Case 2: CDN gives 206 on _wl MPD AND 206 with bytes on video init.mp4 -> promotes to _wl (1080p)
    resolver_ok = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True, cdntoken_provider=lambda u: "tok")
    resolver_ok._slug_mappings = {"tyc-sports": {"seed_rel": "live/c7eds/TyCSport/SA_Live_dash_enc/TyCSport.mpd"}}
    pool_206 = _Pool(init_status=206, init_body=b"\x00\x00\x00\x18ftypiso5")
    resolver_ok._http_pool = pool_206
    resolved_ok = resolver_ok.resolve_stream("tyc-sports")
    assert "/SA_Live_dash_enc_wl/" in resolved_ok
    init_calls = [c for c in pool_206.calls if c[1].endswith("-init.mp4")]
    assert len(init_calls) == 1
    assert init_calls[0][2]["headers"]["Range"] == "bytes=0-63"
    assert init_calls[0][2]["headers"]["Origin"] == "https://portal.app.flow.com.ar"


def test_v212_fhd_cache_key_isolates_edges_and_extracts_baseurl_init():
    r = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True)
    k1 = r._fhd_cache_key("https://edge-mix01-bua.cvattv.com.ar/tok_abc/live/c7eds/TyCSport/SA_Live_dash_enc_wl/TyCSport.mpd")
    k2 = r._fhd_cache_key("https://edge-mix02-mus.cvattv.com.ar/tok_xyz/live/c7eds/TyCSport/SA_Live_dash_enc_wl/TyCSport.mpd")
    assert k1 != k2
    assert "tok_abc" not in k1 and "tok_xyz" not in k2
    assert r.FHD_POSITIVE_TTL_SECONDS == 1800.0
    assert r.FHD_NEGATIVE_TTL_SECONDS == 900.0

    mpd_with_base = (
        b'<MPD><BaseURL>sub/path/</BaseURL>'
        b'<AdaptationSet mimeType="video/mp4">'
        b'<SegmentTemplate initialization="seg-$RepresentationID$-$Bandwidth$.mp4?a=1&amp;b=2"/>'
        b'<Representation id="v1080" bandwidth="5000000" height="1080"/>'
        b'</AdaptationSet></MPD>'
    )
    init_u = r._extract_mpd_probe_init_url(mpd_with_base, "https://edge.invalid/tok_1/live/c/x.mpd")
    assert init_u == "https://edge.invalid/tok_1/live/c/sub/path/seg-v1080-5000000.mp4?a=1&b=2"

    # Large <cenc:pssh> (>512 bytes) before <SegmentTemplate>/<Representation>: must still pick video over audio
    large_pssh = "A" * 700
    mpd_large_pssh = (
        f'<MPD>'
        f'<AdaptationSet mimeType="audio/mp4">'
        f'<SegmentTemplate initialization="audio-$RepresentationID$-init.mp4"/>'
        f'<Representation id="a1" bandwidth="128000"/>'
        f'</AdaptationSet>'
        f'<AdaptationSet>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">'
        f'<cenc:pssh>{large_pssh}</cenc:pssh></ContentProtection>'
        f'<SegmentTemplate initialization="video-$RepresentationID$-init.mp4"/>'
        f'<Representation id="v1080" codecs="avc1.640028" height="1080" bandwidth="5000000"/>'
        f'</AdaptationSet>'
        f'</MPD>'
    ).encode("utf-8")
    init_large = r._extract_mpd_probe_init_url(mpd_large_pssh, "https://edge.invalid/tok_1/live/c/x.mpd")
    assert init_large == "https://edge.invalid/tok_1/live/c/video-v1080-init.mp4"


def test_v212_fetch_manifest_with_clearkey_retries_base_enc_on_wl_403():
    r = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True, cdntoken_provider=lambda u: "tok")
    r._slug_mappings = {"tyc-sports": {"seed_rel": "live/c7eds/TyCSport/SA_Live_dash_enc/TyCSport.mpd"}}
    # Seed channel cache with a stale _wl URL
    wl_url = "https://edge-mix02-mus.cvattv.com.ar/tok_x/live/c7eds/TyCSport/SA_Live_dash_enc_wl/TyCSport.mpd"
    r._channel_cache["tyc-sports"] = (wl_url, time.monotonic() + 120.0)
    calls = []

    class _Pool:
        def request(self, method, url, **kwargs):
            calls.append(url)
            if "/SA_Live_dash_enc_wl/" in url:
                return SimpleNamespace(status=403, headers={}, body=b"Forbidden")
            return SimpleNamespace(status=200, headers={}, body=b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"></MPD>')

    r._http_pool = _Pool()
    raw, final_url = r.fetch_manifest_with_clearkey("tyc-sports")
    assert b"<MPD" in raw
    assert "/SA_Live_dash_enc/" in final_url
    assert "/SA_Live_dash_enc_wl/" not in final_url
    assert len(calls) == 2
    assert r._fhd_cache[r._fhd_cache_key(wl_url)][0] is False


# ── P3-4 Clean Kodi PVR bootstrap (no manual restart) ───────────────────────


def test_v213_p3_4_pvr_provision_enables_instance_and_service_provisions_before_enable(monkeypatch, tmp_path):
    order = []

    monkeypatch.setattr(service_mod, "IN_KODI", True)
    monkeypatch.setattr(service_mod, "is_addon_installed", lambda aid: aid in ("inputstream.adaptive", "pvr.iptvsimple"))
    monkeypatch.setattr(service_mod, "set_addon_enabled", lambda aid, en: order.append(("set_enabled", aid, en)) or True)
    monkeypatch.setattr(service_mod, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service_mod, "get_addon_setting", lambda k, d="": d)
    monkeypatch.setattr(service_mod, "disney_active", lambda *a, **k: False)

    def _fake_provision(port, **kwargs):
        order.append(("provision_pvr", port))
        return pvr_provision.provision_pvr(port, settings_dir=tmp_path, kodi_major=21, **kwargs)

    monkeypatch.setattr(service_mod, "provision_pvr", _fake_provision)
    monkeypatch.setattr(
        service_mod,
        "ensure_pvr_iptvsimple_enabled",
        lambda: order.append(("ensure_pvr_iptvsimple_enabled",)) or True,
    )

    res = service_mod._ensure_dependencies_and_settings(18080)
    assert res.created is True
    assert res.changed is True
    prov_idx = next(i for i, item in enumerate(order) if item[0] == "provision_pvr")
    en_idx = next(i for i, item in enumerate(order) if item[0] == "ensure_pvr_iptvsimple_enabled")
    assert prov_idx < en_idx

    xml_root = ET.parse(str(tmp_path / str(res.instance_file))).getroot()
    enabled_node = xml_root.find(".//setting[@id='kodi_addon_instance_enabled']")
    assert enabled_node is not None and enabled_node.text == "true"


def test_v213_p3_4_repair_cold_start_pvr_clean_kodi_unsettled_reloads_and_respects_guards(monkeypatch):
    reloaded = []
    timeouts = []
    state = {"playing": False, "aborted": False}

    class _FakeMon:
        def abortRequested(self):  # noqa: N802
            return state["aborted"]

        def waitForAbort(self, timeout=0):  # noqa: N802
            return state["aborted"]

    monkeypatch.setattr(service_mod, "IN_KODI", True)
    monkeypatch.setattr(service_mod, "xbmc", SimpleNamespace(executeJSONRPC=lambda p: "{}"))
    monkeypatch.setattr(service_mod, "_is_bool_setting", lambda k, default=True: True)
    monkeypatch.setattr(service_mod, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service_mod, "is_player_active", lambda: state["playing"])
    monkeypatch.setattr(service_mod, "is_addon_installed", lambda aid: True)
    monkeypatch.setattr(
        service_mod,
        "wait_for_pvr_settle",
        lambda *a, **kw: timeouts.append(kw.get("timeout")) or None,
    )
    monkeypatch.setattr(
        service_mod,
        "reload_iptv_simple",
        lambda **kw: reloaded.append(kw) or True,
    )

    service_mod._stop_event.clear()
    # 1) Clean Kodi: provision_created=True & settled=None -> bounded 20s timeout & single reload
    service_mod._repair_cold_start_pvr(provision_changed=True, provision_created=True, monitor=_FakeMon())
    assert timeouts == [20.0]
    assert len(reloaded) == 1
    assert reloaded[0]["require_settled"] is False

    # 2) Player active -> skip reload even if provision_created=True and settled=None
    reloaded.clear()
    state["playing"] = True
    service_mod._repair_cold_start_pvr(provision_changed=True, provision_created=True, monitor=_FakeMon())
    assert reloaded == []

    # 3) Existing install (provision_created=False), even if provision_changed=True & settled=None -> 75s timeout, NO reload (anti-SIGABRT)
    state["playing"] = False
    timeouts.clear()
    service_mod._repair_cold_start_pvr(provision_changed=True, provision_created=False, monitor=_FakeMon())
    assert timeouts == [75.0]
    assert reloaded == []

    # 4) provision_changed=False & provision_created=False & settled=None -> conservative skip
    timeouts.clear()
    service_mod._repair_cold_start_pvr(provision_changed=False, provision_created=False, monitor=_FakeMon())
    assert timeouts == [75.0]
    assert reloaded == []


def test_v214_p0a_pvr_get_channels_uses_limits_50(monkeypatch):
    rpc_calls = []
    monkeypatch.setattr(kodi_rpc, "IN_KODI", True)
    monkeypatch.setattr(kodi_rpc, "_abort_requested", lambda m=None: False)

    def _fake_rpc(method, params=None):
        rpc_calls.append((method, params))
        if method == "PVR.GetProperties":
            return {"result": {"available": True}}
        if method == "PVR.GetChannels":
            return {"result": {"channels": [{"channelid": i} for i in range(50)]}}
        return {}

    monkeypatch.setattr(kodi_rpc, "execute_rpc", _fake_rpc)
    snap = kodi_rpc.pvr_settle_snapshot()
    assert snap == (True, 50)
    assert ("PVR.GetChannels", {"channelgroupid": "alltv", "limits": {"start": 0, "end": 50}}) in rpc_calls


def test_v214_pooled_stream_response_del_closes_safely():
    closed = []
    pool = SimpleNamespace(
        _release=lambda k, c: closed.append(("release", k, c)),
        _close_quietly=lambda c: closed.append(("close_quietly", c)),
    )
    conn = SimpleNamespace(sock=object())
    resp = SimpleNamespace(
        status=200,
        headers={"Content-Length": "4"},
        reason="OK",
        will_close=False,
        isclosed=lambda: False,
        read=lambda amt=None: b"",
        close=lambda: closed.append(("resp_close",)),
    )
    stream = utils._PooledStreamResponse(pool, ("https", "cdn.cvattv.com.ar", 443), conn, resp, "GET")
    stream.__del__()
    assert stream._closed is True
    assert ("resp_close",) in closed
    assert ("close_quietly", conn) in closed

    # __del__ on partially initialized / broken instance must never raise
    broken = object.__new__(utils._PooledStreamResponse)
    broken.__del__()


def test_v214_extract_mpd_probe_init_url_anti_ssrf():
    r = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True)
    manifest = "https://cdn.cvattv.com.ar/live/c7eds/TyC/SA_Live_dash_enc_wl/TyC.mpd"

    # Allowed: same host (relative), subdomain of cvattv.com.ar, subdomain of flow.com.ar
    for init_attr, expected in [
        ("seg-init.mp4", "https://cdn.cvattv.com.ar/live/c7eds/TyC/SA_Live_dash_enc_wl/seg-init.mp4"),
        ("https://edge-mix01.cvattv.com.ar/init.mp4", "https://edge-mix01.cvattv.com.ar/init.mp4"),
        ("https://cdn.bo.flow.com.ar/init.mp4", "https://cdn.bo.flow.com.ar/init.mp4"),
    ]:
        mpd = (
            f'<MPD><AdaptationSet mimeType="video/mp4">'
            f'<SegmentTemplate initialization="{init_attr}"/>'
            f'<Representation id="v1" bandwidth="5000000" height="1080"/>'
            f'</AdaptationSet></MPD>'
        ).encode("utf-8")
        assert r._extract_mpd_probe_init_url(mpd, manifest) == expected

    # Blocked: non-http schemes, metadata IP, external domain, suffix-spoofed domain, BaseURL SSRF
    blocked_cases = [
        ('<MPD><AdaptationSet mimeType="video/mp4"><SegmentTemplate initialization="file:///etc/passwd"/></AdaptationSet></MPD>', manifest),
        ('<MPD><AdaptationSet mimeType="video/mp4"><SegmentTemplate initialization="http://169.254.169.254/latest/meta-data/"/></AdaptationSet></MPD>', manifest),
        ('<MPD><AdaptationSet mimeType="video/mp4"><SegmentTemplate initialization="https://cvattv.com.ar.evil.com/init.mp4"/></AdaptationSet></MPD>', manifest),
        ('<MPD><AdaptationSet mimeType="video/mp4"><SegmentTemplate initialization="https://cdn.cvattv.com.ar@evil.com/init.mp4"/></AdaptationSet></MPD>', manifest),
        ('<MPD><BaseURL>http://127.0.0.1:8080/internal/</BaseURL><AdaptationSet mimeType="video/mp4"><SegmentTemplate initialization="secret.mp4"/></AdaptationSet></MPD>', manifest),
    ]
    for mpd_xml, m_url in blocked_cases:
        assert r._extract_mpd_probe_init_url(mpd_xml.encode("utf-8"), m_url) is None



