"""R8.8 tests: prewarm invalidation, Disney+ quality/events, snapshot_sync, and Flow M11 keepalive."""

from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import time
import urllib.error
import urllib.request
from unittest.mock import MagicMock

import pytest

from resources.lib import device_profile, flow_cdntoken, http_server, prewarm_store, snapshot_sync


def _make_jwt(exp: float) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    pl = (
        base64.urlsafe_b64encode(json.dumps({"exp": int(exp)}).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )
    return f"{hdr}.{pl}.sig"


def _obf_dat(payload: dict, key: str) -> bytes:
    raw = json.dumps(payload).encode("utf-8")
    kb = hashlib.sha256(key.encode("utf-8")).digest()
    xored = bytes(b ^ kb[idx % len(kb)] for idx, b in enumerate(raw))
    return base64.b64encode(xored)


def test_prewarm_playlist_invalidated_when_disney_or_settings_newer(tmp_path):
    payload = b"#EXTM3U\nhttp://127.0.0.1:18080/kodi/live/tyc.mpd\n"
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=1) is True
    snap = prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080)
    assert snap is not None

    for dep_name in (
        prewarm_store.DISNEY_BINDINGS_NAME,
        prewarm_store.DISNEY_SESSION_NAME,
        prewarm_store.SETTINGS_NAME,
    ):
        dep = tmp_path / dep_name
        dep.write_bytes(b"{}")
        newer = snap.saved_at + 10.0
        os.utime(dep, (newer, newer))
        assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is None
        dep.unlink()


def test_http_server_uses_prewarm_only_before_resolver_and_live_after(monkeypatch, tmp_path):
    http_server._clear_m3u_cache()
    monkeypatch.setattr(http_server, "_cached_profile_dir", None)
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)

    stale = b'#EXTM3U\n#EXTINF:-1 tvg-id="old",Old Event\nhttp://127.0.0.1:18080/disney/live/old.m3u8\n'
    assert (
        prewarm_store.save_playlist_snapshot(
            str(tmp_path),
            stale,
            18080,
            channel_count=1,
            app_version=http_server.APP_VERSION,
        )
        is True
    )

    class _Cap:
        def __init__(self):
            self.status = 0
            self.headers: dict = {}
            self.body = bytearray()

    def _make_handler(resolver_obj):
        cap = _Cap()
        h = object.__new__(http_server.FlowProxyHandler)
        h.path = "/playlist.m3u"
        h.command = "GET"
        h.headers = {"Host": "127.0.0.1:18080"}
        h.server = SimpleNamespace(server_port=18080, stop_event=SimpleNamespace(is_set=lambda: False))
        h.resolver = resolver_obj
        h.magma_resolver = SimpleNamespace(get_channels=lambda: {}, get_stream_headers=lambda: "")
        h.send_response = lambda code, msg=None: setattr(cap, "status", int(code))
        h.send_header = lambda k, v: cap.headers.__setitem__(k, v)
        h.end_headers = lambda: None
        h._write_body = lambda data: (cap.body.extend(data) or True)
        return h, cap

    # Before warmup (resolver is None) -> prewarm snapshot served
    monkeypatch.setattr(http_server.FlowProxyHandler, "resolver", None, raising=False)
    monkeypatch.setattr(
        http_server.FlowProxyHandler,
        "get_resolver",
        classmethod(lambda cls: SimpleNamespace(_slug_mappings={}, local_logos_only=False)),
    )
    h1, cap1 = _make_handler(None)
    h1._handle_request(is_head=False)
    assert cap1.status == 200
    assert b"Old Event" in bytes(cap1.body)

    # Once resolver exists -> live _serve_m3u reflects updated Disney+ events
    live_res = SimpleNamespace(_slug_mappings={}, _mappings_version=1, local_logos_only=False)
    live_disney = SimpleNamespace(
        max_resolution="1080p",
        bindings_version="v-live-2",
        get_bindings=lambda allow_stale=True: {
            "disney-live-ev1": {"content_type": "live", "title": "Fresh Event 1"},
            "disney-live-ev2": {"content_type": "live", "title": "Fresh Event 2"},
        },
    )
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: True)
    monkeypatch.setattr(http_server.FlowProxyHandler, "_disney_or_none", classmethod(lambda cls: live_disney))
    monkeypatch.setattr(http_server, "get_default_vault", lambda: SimpleNamespace(_version=1))
    monkeypatch.setattr(http_server, "_get_epg_ids", lambda: {})

    h2, cap2 = _make_handler(live_res)
    h2._handle_request(is_head=False)
    assert cap2.status == 200
    body2 = bytes(cap2.body)
    assert b"Fresh Event 1" in body2 and b"Fresh Event 2" in body2
    assert b"Old Event" not in body2


def test_disney_m3u_uses_manual_osd_and_adequate_bandwidth():
    light_prof = device_profile.get_device_profile(
        mode_override="light",
        hw=device_profile.HardwareInfo(
            ram_mib=1024,
            ram_avail_mib=500,
            cma_mib=256,
            cpu_count=4,
            arch="armv7",
            bits=32,
            platform="linux",
            soc_hint="amlogic",
            py_version="3.11",
            embedded_linux=True,
            spoofed_ram=False,
        ),
    )
    res1080, bw1080 = device_profile.resolve_disney_resolution("1080p", light_prof)
    assert res1080 == "1080p" and bw1080 >= 9_000_000

    res720, bw720 = device_profile.resolve_disney_resolution("720p", light_prof)
    assert res720 == "720p" and bw720 == 8_500_000

    res720_30, bw720_30 = device_profile.resolve_disney_resolution("720p30", light_prof)
    assert res720_30 == "720p" and bw720_30 == 5_500_000

    lines = http_server.FlowProxyHandler._disney_m3u_lines(
        "http://127.0.0.1:18080",
        {"disney-linear-espn": {"content_type": "linear", "title": "ESPN (DISNEY+)"}},
        "1080p",
        False,
        None,
    )
    joined = "\n".join(lines)
    assert "#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd" in joined
    assert "#KODIPROP:inputstream.adaptive.stream_selection_type=fixed-res" not in joined
    bw_lines = [
        int(line.split("=", 1)[1])
        for line in lines
        if line.startswith("#KODIPROP:inputstream.adaptive.chooser_bandwidth_max=")
    ]
    assert len(bw_lines) == 1 and bw_lines[0] >= 9_000_000


def test_snapshot_sync_decode_etag_and_security(monkeypatch, tmp_path):
    snapshot_sync.clear_etag_cache()
    key = "TEST_KEY_2026"
    doc = {"access_token": "tok_v2", "token_generation": 157, "expires_at": 2000000000.0}
    raw_dat = _obf_dat(doc, key)
    assert snapshot_sync.decode_snapshot_payload(raw_dat, dat_key=key) == doc

    # Reject HTTP scheme
    with pytest.raises(ValueError):
        snapshot_sync.fetch_remote_snapshot("http://example.invalid/snap.json")

    # Gist API #fragment + ETag 304 handling
    calls = {"n": 0}

    class _Resp:
        status = 200
        headers = {"ETag": '"etag-1"'}

        def __init__(self, payload: bytes):
            self._payload = payload

        def read(self, n=-1):
            return self._payload if n < 0 else self._payload[:n]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=15.0, context=None):
        calls["n"] += 1
        if calls["n"] == 1:
            gist_body = json.dumps({
                "files": {
                    "disney_session.dat": {
                        "content": raw_dat.decode("ascii"),
                        "truncated": False,
                    }
                }
            }).encode("utf-8")
            return _Resp(gist_body)
        assert req.get_header("If-none-match") == '"etag-1"'
        raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", http.client.HTTPMessage(), io.BytesIO(b""))

    monkeypatch.setattr(snapshot_sync.urllib.request, "urlopen", _fake_urlopen)
    src = "https://api.github.com/gists/0123456789abcdef#disney_session.dat"

    # Strict snapshot_reader lock: reject payload containing refresh_token
    bad_dat = _obf_dat({"access_token": "x", "refresh_token": "secret_rt"}, key)
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: snapshot_sync.decode_snapshot_payload(bad_dat, dat_key=key))
    assert snapshot_sync.sync_disney_session_snapshot(tmp_path, src, dat_key=key) is False
    assert not (tmp_path / "disney_session.json").exists()

    # Restore real fetch_remote_snapshot for ETag 200 -> 304 check
    monkeypatch.undo()
    monkeypatch.setattr(snapshot_sync.urllib.request, "urlopen", _fake_urlopen)
    assert snapshot_sync.sync_disney_session_snapshot(tmp_path, src, dat_key=key) is True
    assert (tmp_path / "disney_session.json").exists()
    # Second call receives 304 -> False
    assert snapshot_sync.sync_disney_session_snapshot(tmp_path, src, dat_key=key) is False

    # Prevent downgrade in Flow credentials
    cred_path = tmp_path / "flow_credentials.json"
    newer_cred = {
        "userDeviceToken": "tok_new",
        "profile": "p1",
        "deviceId": "d1",
        "categories": "c1",
        "captured_at": "2026-12-04T05:00:00+00:00",
        "deviceInfo": {"type": "cloud_client"},
    }
    older_cred = dict(newer_cred, userDeviceToken="tok_old", captured_at="2026-12-04T01:00:00+00:00")
    cred_path.write_text(json.dumps(newer_cred), encoding="utf-8")
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: older_cred)
    assert snapshot_sync.sync_flow_credentials_snapshot(cred_path, "https://example.invalid/f.dat") is False
    assert json.loads(cred_path.read_text(encoding="utf-8"))["userDeviceToken"] == "tok_new"


def test_flow_cdntoken_keepalive_preserves_jwt_and_pulls_on_4110(monkeypatch, tmp_path):
    cred_path = tmp_path / "flow_credentials.json"
    base_creds = {
        "userDeviceToken": "udt_v1",
        "profile": "prof1",
        "deviceId": "dev1",
        "user": "u1",
        "deviceInfo": {"type": "cloud_client"},
    }
    cred_path.write_text(json.dumps(base_creds), encoding="utf-8")

    jwt1 = _make_jwt(time.time() + 26 * 3600)
    jwt2 = _make_jwt(time.time() + 26 * 3600)
    calls: list[str] = []

    class _FakeResp:
        def __init__(self, status: int, body: dict, headers: dict | None = None):
            self.status = status
            self.headers = headers or {}
            self._raw = json.dumps(body).encode("utf-8")

        def read(self, n=-1):
            return self._raw

        def close(self):
            pass

    def _opener(req, timeout=10.0):
        pl = json.loads(req.data.decode("utf-8"))
        udt = pl["userDeviceToken"]
        calls.append(udt)
        if udt == "udt_v1" and len(calls) == 1:
            return _FakeResp(200, {"tokens": {"session": jwt1}})
        if udt == "udt_v1":
            return _FakeResp(403, {"errors": [{"code": 4110}]})
        if udt == "udt_v2":
            return _FakeResp(200, {"tokens": {"session": jwt2}})
        return _FakeResp(429, {}, {"Retry-After": "120"})

    settings_map = {
        "flow_credentials_source": "",
        "flow_credentials_key": "",
    }
    monkeypatch.setattr(flow_cdntoken, "get_addon_setting", lambda k, d="": settings_map.get(k, d))

    mgr = flow_cdntoken.FlowCdnTokenManager(credentials_path=cred_path, opener=_opener)
    # Initial keepalive fetches jwt1
    assert mgr.maybe_keepalive(interval_seconds=4 * 3600) is True
    assert mgr._session_jwt == jwt1
    # Calling again before 4h does nothing
    assert mgr.maybe_keepalive(interval_seconds=4 * 3600) is False
    assert len(calls) == 1

    # Simulate 4h elapsed -> 403/4110 without remote source: preserves jwt1 & enters backoff
    mgr._last_session_refresh_ts = time.time() - (5 * 3600)
    assert mgr.maybe_keepalive(interval_seconds=4 * 3600) is False
    assert mgr._session_jwt == jwt1
    assert mgr.get_status()["has_session"] is True
    assert mgr._auth_backoff_until > time.monotonic()

    # Backoff blocks immediate retry without hitting network
    prev_calls = len(calls)
    assert mgr.get_session_jwt(force_refresh=True) is None
    assert len(calls) == prev_calls

    # Simulate remote pull delivering udt_v2 -> clears backoff and refreshes to jwt2
    mgr._auth_backoff_until = 0.0
    mgr._last_remote_pull_mono = 0.0
    settings_map["flow_credentials_source"] = "https://example.invalid/flow.dat"
    monkeypatch.setattr(
        flow_cdntoken,
        "sync_flow_credentials_snapshot",
        lambda target, src, dat_key="": (
            target.write_text(json.dumps(dict(base_creds, userDeviceToken="udt_v2")), encoding="utf-8")
            or True
        ),
    )
    assert mgr.get_session_jwt(force_refresh=True) == jwt2
    assert mgr._credentials["userDeviceToken"] == "udt_v2"
