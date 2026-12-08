"""R7: relay MPD vivo, backpressure HTTP, DRM sin JSON-RPC, snapshots y locks.

100 % offline. Los módulos se importan de forma diferida y no se toca
``resources/lib/disney/``.
"""

from __future__ import annotations

import http.server
import importlib
import json
import os
import sys
import threading
import time
import urllib.request
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_MODULES: dict = {}


def _m(dotted: str):
    if dotted not in _MODULES:
        _MODULES[dotted] = importlib.import_module(dotted)
    return _MODULES[dotted]


def _response(status: int, body: bytes = b"", headers=None):
    utils = _m("resources.lib.utils")
    return utils.HttpResponse(status=status, headers=headers or {}, body=body)


class _RecordingPool:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if not self.responses:
            raise AssertionError("respuesta HTTP inesperada")
        return self.responses.pop(0)


# ---------------------------------------------------------------- 1. MPD relay

@pytest.mark.parametrize("bad_status", [401, 403, 410])
def test_fetch_live_manifest_reresolves_once_on_auth_errors(monkeypatch, bad_status):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    urls = [
        "https://cdn.example.invalid/a/manifest.mpd",
        "https://cdn.example.invalid/b/manifest.mpd",
    ]
    resolved = []

    def _resolve(slug):
        resolved.append(slug)
        return urls[min(len(resolved) - 1, len(urls) - 1)]

    monkeypatch.setattr(resolver, "resolve_stream", _resolve)
    pool = _RecordingPool([
        _response(bad_status, b""),
        _response(200, b"<MPD/>", {"Content-Type": "application/dash+xml"}),
    ])
    monkeypatch.setattr(resolver, "_http_pool", pool)

    body, content_type, final_url = resolver.fetch_live_manifest("canal")
    assert body == b"<MPD/>"
    assert content_type == "application/dash+xml"
    assert final_url == urls[1]
    assert resolved == ["canal", "canal"]
    assert len(pool.calls) == 2


def test_fetch_live_manifest_gives_up_after_single_retry(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    monkeypatch.setattr(resolver, "resolve_stream", lambda slug: "https://cdn.example.invalid/x.mpd")
    pool = _RecordingPool([_response(403, b""), _response(410, b"")])
    monkeypatch.setattr(resolver, "_http_pool", pool)

    with pytest.raises(RuntimeError):
        resolver.fetch_live_manifest("canal")
    assert len(pool.calls) == 2


def test_rewrite_live_manifest_removes_location_and_injects_baseurl():
    flow_proxy = _m("resources.lib.flow_proxy")
    mpd = (
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013">'
        b"<Location>https://cdn.example.invalid/live/next.mpd</Location>"
        b'<Period><ContentProtection schemeIdUri="urn:uuid:00000000-0000-0000-0000-000000000000" '
        b'cenc:default_KID="01234567-89ab-cdef-0123-456789abcdef">'
        b"<cenc:pssh>AAAA</cenc:pssh></ContentProtection></Period>"
        b"</MPD>"
    )
    out = flow_proxy.rewrite_live_manifest_baseurl(
        mpd, "https://cdn.example.invalid/live/canal/manifest.mpd"
    )
    assert isinstance(out, bytes)
    assert b"Location" not in out
    assert b"ContentProtection" in out
    assert b'cenc:default_KID="' in out
    assert b"<cenc:pssh>" in out
    assert b"ns1:" not in out
    assert b"<BaseURL>https://cdn.example.invalid/live/canal/</BaseURL>" in out


def test_fetch_live_manifest_returns_redirected_final_url(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    utils = _m("resources.lib.utils")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    monkeypatch.setattr(resolver, "resolve_stream", lambda slug: "https://router.example.invalid/live/manifest.mpd")
    edge_url = "https://edge-07.example.invalid/cdn/live/manifest.mpd"
    resp = utils.HttpResponse(
        status=200,
        headers={"Content-Type": "application/dash+xml"},
        body=b"<MPD/>",
        final_url=edge_url,
    )
    pool = _RecordingPool([resp])
    monkeypatch.setattr(resolver, "_http_pool", pool)

    body, content_type, final_url = resolver.fetch_live_manifest("canal")
    assert body == b"<MPD/>"
    assert content_type == "application/dash+xml"
    assert final_url == edge_url


def test_rewrite_live_manifest_absolutizes_relative_baseurl():
    flow_proxy = _m("resources.lib.flow_proxy")
    mpd = (
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">'
        b"<BaseURL>segments/</BaseURL><Period/>"
        b"</MPD>"
    )
    out = flow_proxy.rewrite_live_manifest_baseurl(
        mpd, "https://cdn.example.invalid/live/canal/manifest.mpd"
    )
    assert b"https://cdn.example.invalid/live/canal/segments/" in out


def _live_handler(path: str, resolver):
    http_server = _m("resources.lib.http_server")
    cap = SimpleNamespace(status=None, headers={}, body=BytesIO(), writes=[])
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = path
    handler.command = "GET"
    handler.headers = {"Host": "127.0.0.1:18080"}
    handler.server = SimpleNamespace(server_port=18080)
    handler.wfile = cap.body
    handler.rfile = BytesIO()
    handler.close_connection = False
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: (cap.writes.append(len(data)), cap.body.write(data))[1] or True
    handler.resolver = resolver
    handler.magma_resolver = None
    return handler, cap


def test_kodi_live_uses_302_redirect_without_polling_cdn():
    target = "https://cdn.example.invalid/tok_abc/live/canal/manifest.mpd"

    class _RedirectResolver:
        _slug_mappings = {"canal": {"seed_rel": "live/canal/SA_Live_dash_enc/canal.mpd"}}
        local_logos_only = False

        def __init__(self):
            self.resolve_calls = 0

        def resolve_stream(self, slug):
            self.resolve_calls += 1
            return target

        def fetch_live_manifest(self, slug):
            raise AssertionError("R7.1 no debe pollear el MPD desde Python")

    resolver = _RedirectResolver()
    handler, cap = _live_handler("/kodi/live/canal.mpd", resolver)
    handler._handle_request()

    assert cap.status == 302
    assert cap.headers["Location"] == target
    assert cap.headers["Cache-Control"] == "no-cache, no-store"
    assert resolver.resolve_calls == 1


@pytest.mark.parametrize("bad_status", [403, 429])
def test_seed_403_or_429_triggers_30s_cooldown_without_hammering(monkeypatch, bad_status):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    resolver._slug_mappings = {"canal": {"seed_rel": "live/canal/SA_Live_dash_enc/canal.mpd"}}
    pool = _RecordingPool([_response(bad_status, b"Forbidden")])
    monkeypatch.setattr(resolver, "_http_pool", pool)

    with pytest.raises(RuntimeError):
        resolver.resolve_stream("canal")
    assert len(pool.calls) == 1

    # Segunda llamada dentro del cooldown de 30s no debe golpear la CDN.
    with pytest.raises(RuntimeError, match="Cooldown"):
        resolver.resolve_stream("canal")
    assert len(pool.calls) == 1


def test_kodi_live_direct_hls_keeps_302_and_never_relays():
    target = "https://cdn.example.invalid/live/directo/master.m3u8"

    class _DirectResolver:
        _slug_mappings = {"directo": {"direct_url": target, "manifest_type": "hls"}}
        local_logos_only = False

        def resolve_stream(self, slug):
            return target

        def fetch_live_manifest(self, slug):
            raise AssertionError("un direct_url no-MPD no debe relayarse")

    handler, cap = _live_handler("/kodi/live/directo.m3u8", _DirectResolver())
    handler._handle_request()

    assert cap.status == 302
    assert cap.headers["Location"] == target


# ------------------------------------------------- 2. Backpressure sin bloqueo

class _FakeSocket:
    def __init__(self):
        self.sent = b""
        self.closed = False

    def sendall(self, data):
        self.sent += data

    def close(self):
        self.closed = True


class _OneSlotServer(_m("resources.lib.http_server").ThreadedHTTPServer):
    max_workers = 1


def test_process_request_returns_503_without_blocking_when_pool_full():
    server = _OneSlotServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    try:
        assert server._worker_slots.acquire(blocking=False) is True
        sock = _FakeSocket()
        started = time.monotonic()
        server.process_request(sock, ("127.0.0.1", 12345))
        elapsed = time.monotonic() - started
        assert elapsed < 0.25
        assert b"503" in sock.sent
        assert b"Retry-After: 1" in sock.sent
        assert sock.closed is True
    finally:
        try:
            server._worker_slots.release()
        except ValueError:
            pass
        server.server_close()


def test_process_request_releases_slot_and_socket_on_thread_start_error(monkeypatch):
    http_server = _m("resources.lib.http_server")
    server = _OneSlotServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)

    class _BoomThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("thread start failed")

    monkeypatch.setattr(http_server.threading, "Thread", _BoomThread)
    try:
        sock = _FakeSocket()
        server.process_request(sock, ("127.0.0.1", 12345))
        assert sock.closed is True
        # El slot debe haberse liberado pese al fallo de start().
        assert server._worker_slots.acquire(blocking=False) is True
        server._worker_slots.release()
    finally:
        server.server_close()


# ------------------------------------------------ 3. /status sin JSON-RPC

def test_status_never_calls_jsonrpc_from_http_worker(monkeypatch):
    http_server = _m("resources.lib.http_server")
    device_profile = _m("resources.lib.device_profile")
    kodi_rpc = _m("resources.lib.kodi_rpc")

    def _forbidden(*args, **kwargs):
        raise AssertionError("JSON-RPC ejecutado desde un worker HTTP")

    monkeypatch.setattr(device_profile, "detect_drm_capabilities", _forbidden)
    monkeypatch.setattr(kodi_rpc, "execute_rpc", _forbidden)
    http_server.set_cached_drm_capabilities(
        {"widevine_level": "L1", "clearkey_available": True, "inputstream_adaptive": True}
    )

    server, port = http_server.create_flow_server(0)
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
        assert data["drm"]["widevine_level"] == "L1"
        assert data["drm"]["clearkey_available"] is True
    finally:
        server.stop_event.set()
        server.shutdown()
        thread.join(timeout=2)
        try:
            server.server_close()
        except OSError:
            pass


# ------------------------------------- 4. prewarm_store: ClearKey permitido

def test_prewarm_allows_valid_clearkey_kodiprop_and_local_disney_license(tmp_path):
    prewarm_store = _m("resources.lib.prewarm_store")
    kid = b"0" * 32
    key = b"1" * 32
    payload = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="canal",Canal\n'
        b"#KODIPROP:inputstream=inputstream.adaptive\n"
        b"#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|" + kid + b":" + key + b"\n"
        b"http://127.0.0.1:18080/kodi/live/canal.mpd\n"
        b'#EXTINF:-1 tvg-id="disney",Disney\n'
        b"#KODIPROP:inputstream.adaptive.license_type=com.widevine.alpha\n"
        b"#KODIPROP:inputstream.adaptive.license_key="
        b"http://127.0.0.1:18080/disney/license/abc|Content-Type=application/octet-stream|R{SSM}|\n"
        b"http://127.0.0.1:18080/disney/live/abc.m3u8\n"
    )
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=2) is True
    snap = prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080)
    assert snap is not None and snap.payload == payload


def test_prewarm_still_rejects_clearkey_outside_allowed_kodiprop(tmp_path):
    prewarm_store = _m("resources.lib.prewarm_store")
    bad = (
        b"#EXTM3U\n"
        b"http://127.0.0.1:18080/x "
        b"0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef\n"
    )
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), bad, 18080) is False
    assert not (tmp_path / prewarm_store.PLAYLIST_NAME).exists()


def test_prewarm_rejects_remote_license_key_kodiprop(tmp_path):
    prewarm_store = _m("resources.lib.prewarm_store")
    bad = (
        b"#EXTM3U\n"
        b"#KODIPROP:inputstream.adaptive.license_key=https://remote.example.invalid/license\n"
        b"http://127.0.0.1:18080/kodi/live/canal.mpd\n"
    )
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), bad, 18080) is False


# ------------------------------------------- 5. pvr_provision: flock deadline

def test_pvr_provision_lock_times_out_without_blocking_forever(tmp_path):
    pvr_provision = _m("resources.lib.pvr_provision")
    try:
        import fcntl
    except ImportError:  # pragma: no cover - Windows
        pytest.skip("flock no disponible")

    lock_path = tmp_path / ".pvr_provision.lock"
    holder = open(str(lock_path), "a+b")
    fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
    try:
        started = time.monotonic()
        with pvr_provision._lock(lock_path, timeout=0.2):
            entered = time.monotonic()
        elapsed = entered - started
        assert elapsed < 1.0
    finally:
        fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
        holder.close()


# --------------------- 6. prewarm_store invalidación y /api/channels sin secretos

def test_load_playlist_snapshot_invalidated_when_vault_newer_than_snapshot(tmp_path):
    prewarm_store = _m("resources.lib.prewarm_store")
    payload = b"#EXTM3U\nhttp://127.0.0.1:18080/a.mpd\n"
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=1) is True

    snap = prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080)
    assert isinstance(snap, prewarm_store.Snapshot)

    vault_path = tmp_path / "flow_keys_vault.json"
    vault_path.write_bytes(b'{"keys":{}}')
    newer = snap.saved_at + 10
    os.utime(vault_path, (newer, newer))

    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is None


def test_invalidate_playlist_snapshot_removes_playlist_and_preserves_epg_meta(tmp_path):
    prewarm_store = _m("resources.lib.prewarm_store")
    payload = b"#EXTM3U\nhttp://127.0.0.1:18080/a.mpd\n"
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=1) is True
    assert prewarm_store.save_epg_snapshot(str(tmp_path), b"<tv/>") is True

    prewarm_store.invalidate_playlist_snapshot(str(tmp_path))

    assert not (tmp_path / "playlist.m3u").exists()
    assert prewarm_store.load_playlist_snapshot(str(tmp_path), expected_port=18080) is None
    assert prewarm_store.load_epg_snapshot(str(tmp_path)) is not None


def test_sync_and_cache_clear_invalidate_disk_playlist_snapshot(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    prewarm_store = _m("resources.lib.prewarm_store")

    monkeypatch.setattr(http_server, "_cached_profile_dir", None)
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)

    payload = b"#EXTM3U\nhttp://127.0.0.1:18080/a.mpd\n"
    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=1) is True
    assert (tmp_path / "playlist.m3u").exists()

    resolver = SimpleNamespace(_slug_mappings={}, _channel_cache={"a": 1}, _seed_backoff_until=99.0)
    handler, cap = _live_handler("/api/cache/clear", resolver)
    handler.command = "POST"
    handler.do_POST()
    assert cap.status == 200
    assert not (tmp_path / "playlist.m3u").exists()

    assert prewarm_store.save_playlist_snapshot(str(tmp_path), payload, 18080, channel_count=1) is True
    assert (tmp_path / "playlist.m3u").exists()

    monkeypatch.setattr(http_server, "get_default_vault", lambda: SimpleNamespace(load=lambda force=False: 0))
    monkeypatch.setattr(
        http_server,
        "get_epg_provider",
        lambda: SimpleNamespace(_schedule_epg_refresh=lambda force=False: True),
    )
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)

    handler, cap = _live_handler("/sync", resolver)
    handler.command = "POST"
    handler.magma_resolver = SimpleNamespace(reload=lambda: None, get_channels=lambda: {})
    handler.do_POST()
    assert cap.status == 200
    assert not (tmp_path / "playlist.m3u").exists()


def test_api_channels_exposes_channel_id_without_clearkey_secrets(monkeypatch):
    http_server = _m("resources.lib.http_server")
    utils = _m("resources.lib.utils")

    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(
        utils,
        "get_addon_setting",
        lambda key, default="": "false" if key == "magma_enabled" else default,
    )

    resolver = SimpleNamespace(
        _slug_mappings={
            "el-trece": {
                "canonical_name": "El Trece",
                "seed_rel": "live/c3eds/ArtearHD/SA_Live_dash_cenc/ArtearHD.mpd",
            }
        }
    )
    handler, cap = _live_handler("/api/channels?source=flow", resolver)
    handler._handle_request()

    assert cap.status == 200
    raw_body = cap.body.getvalue().decode("utf-8")
    doc = json.loads(raw_body)
    assert len(doc["channels"]) == 1
    assert doc["channels"][0]["channel_id"] == "ArtearHD"
    assert "drm_legacy" not in raw_body
    assert "org.w3.clearkey" not in raw_body
    assert "clearkey" not in raw_body.lower()

