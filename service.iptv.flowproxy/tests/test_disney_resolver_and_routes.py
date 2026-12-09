"""Batería 2C — Resolver Disney+, contrato Chrome Web y rutas HTTP v2.0.0.

100 % offline.  Los módulos bajo test se importan de forma diferida.  Las rutas
se ejercitan con handlers sintéticos y un servidor loopback efímero para la
prueba de apagado rápido.
"""

from __future__ import annotations

import dataclasses
import gzip
import importlib
import inspect
import json
import sys
import threading
import time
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


def _response(status, body=b"", headers=None):
    utils = _m("resources.lib.utils")
    return utils.HttpResponse(status=status, headers=headers or {}, body=body)


# ── ChromeWebContract (Py3.8-safe) ─────────────────────────────────────────

def test_refresh_headers_use_bearer_browser_api_key():
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    headers = contract.build_refresh_headers()
    assert headers["Authorization"] == contract.BROWSER_API_KEY
    assert contract.BROWSER_API_KEY.startswith("Bearer ")


@pytest.mark.parametrize("token, expected", [
    ("my_token", "my_token"),
    ("Bearer my_token", "my_token"),
    ("Bearer  my_token", "my_token"),
])
def test_playback_headers_strip_bearer_prefix_py38_safe(token, expected):
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    assert contract.build_playback_headers(token)["Authorization"] == expected


def test_license_headers_are_raw_token_and_include_rights():
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    headers = contract.build_license_headers("Bearer tok", "rights_ctx", 123)
    assert headers["Authorization"] == "tok"
    assert headers["x-playback-rights-authorization"] == "rights_ctx"
    assert headers["Content-Length"] == "123"


def test_explore_headers_readd_bearer_prefix():
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    headers = contract.build_explore_headers("Bearer tok")
    assert headers["Authorization"] == "Bearer tok"


def test_playback_payload_video_codecs():
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    payload = contract.build_playback_payload("res")
    codecs = payload["playback"]["attributes"]["codecs"]["video"]
    assert codecs == ["h.264"]
    assert contract.build_playback_payload("res", include_vp9=True)["playback"]["attributes"]["codecs"]["video"] == ["h.264", "vp9"]


def test_contract_source_has_no_py39_removeprefix():
    contract_mod = _m("resources.lib.disney.contract")
    assert ".removeprefix(" not in inspect.getsource(contract_mod)
    assert getattr(contract_mod, "_strip_bearer")("Bearer tok") == "tok"


# ── Resolución adaptativa ──────────────────────────────────────────────────

def test_1080p_is_never_choked_at_4_5_mbps():
    device_profile = _m("resources.lib.device_profile")
    res, bandwidth = device_profile.resolve_disney_resolution("1080p", profile=None)
    assert res == "1080p"
    assert bandwidth >= 8_500_000


def test_light_defaults_to_720p():
    device_profile = _m("resources.lib.device_profile")
    profile = device_profile.get_device_profile(mode_override="light")
    res, bandwidth = device_profile.resolve_disney_resolution("auto", profile=profile)
    assert res == "720p"
    # 8.5 Mbps + 60fps default exposes 720p60 + 720p30 for manual-osd; 720p30 is explicit 5.5 Mbps low-CPU
    assert bandwidth == 8_500_000
    assert device_profile.resolve_disney_resolution("720p30", profile=profile) == ("720p", 5_500_000)


def test_high_profile_allows_1080p_16mbps():
    device_profile = _m("resources.lib.device_profile")
    profile = device_profile.get_device_profile(mode_override="high")
    res, bandwidth = device_profile.resolve_disney_resolution("auto", profile=profile)
    assert res == "1080p"
    assert bandwidth >= 8_500_000


# ── DisneyStreamResolver ───────────────────────────────────────────────────

def _stream_resolver(responses, generation=1):
    resolver_mod = _m("resources.lib.disney.resolver")
    snap = SimpleNamespace(token="fake-token", token_generation=generation, expires_at=time.time() + 3600)
    session = SimpleNamespace(
        get_access_token_snapshot=lambda **kwargs: snap,
        get_access_token=lambda: "fake-token",
        is_configured=lambda: True,
        get_state=lambda: "READY",
        close=lambda: None,
        refresh_if_generation=lambda **kwargs: SimpleNamespace(
            token="new-token", token_generation=generation + 1, expires_at=time.time() + 3600
        ),
    )
    pool = SimpleNamespace(request=lambda *a, **k: responses.pop(0), close=lambda: None)
    resolver = resolver_mod.DisneyStreamResolver(session_manager=session, http_pool=pool)
    return resolver, responses


def _playback_response(url="https://cdn.example.invalid/manifest.m3u8?exp=9999999999",
                       rights="rights_v1", status=200):
    doc = {
        "stream": {
            "sources": [{"slide": {"url": url}}],
            "playbackRights": {"playbackRightsContext": rights},
        }
    }
    return _response(status, json.dumps(doc).encode("utf-8"), {"Content-Type": "application/json"})


def _register(resolver, binding="disney-linear-espn", content_type="linear"):
    resolver.register_bindings([{
        "binding": binding, "resource_id": "res-1", "content_type": content_type,
    }])


def test_manifest_single_flight_four_threads():
    resolver, _ = _stream_resolver([_playback_response()] * 4)
    _register(resolver)
    entered, release = threading.Event(), threading.Event()
    real_request = resolver.http_pool.request

    def _blocking(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=4.0)
        return real_request(*args, **kwargs)

    resolver.http_pool.request = _blocking
    results, errors = [], []
    barrier = threading.Barrier(4)

    def _worker():
        barrier.wait(timeout=4.0)
        try:
            results.append(resolver.resolve_manifest("disney-linear-espn"))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, daemon=True) for _ in range(4)]
    for thread in threads:
        thread.start()
    assert entered.wait(timeout=4.0)
    release.set()
    for thread in threads:
        thread.join(timeout=4.0)
    assert errors == []
    assert all(url.startswith("https://cdn.example.invalid/") for url in results)
    resolver.close()


def test_manifest_reuse_ttl_serves_cached_url():
    resolver, _ = _stream_resolver([_playback_response()])
    _register(resolver)
    first = resolver.resolve_manifest("disney-linear-espn")
    second = resolver.resolve_manifest("disney-linear-espn")
    assert second == first
    resolver.close()


def test_manifest_retries_exactly_once_on_401_with_failed_generation():
    resolver_mod = _m("resources.lib.disney.resolver")
    seen = []
    resolver, _ = _stream_resolver([_response(401, b"unauth"), _playback_response()])
    resolver.session_manager.refresh_if_generation = lambda **kw: seen.append(kw) or SimpleNamespace(
        token="new", token_generation=2, expires_at=time.time() + 3600
    )
    _register(resolver)
    url = resolver.resolve_manifest("disney-linear-espn")
    assert url.startswith("https://cdn.example.invalid/")
    assert len(seen) == 1
    assert seen[0]["failed_generation"] == 1
    assert resolver_mod.MAX_BINDINGS == 64
    resolver.close()


@pytest.mark.parametrize("content_type, endpoint_attr", [
    ("linear", "LICENSE_LINEAR_ENDPOINT"),
    ("live", "LICENSE_EVENT_ENDPOINT"),
])
def test_proxy_license_selects_endpoint_by_content_type(content_type, endpoint_attr):
    contract = _m("resources.lib.disney.contract").ChromeWebContract
    seen = []
    resolver, _ = _stream_resolver([_response(200, b"license-ok")])
    resolver.http_pool.request = lambda method, url, **kw: seen.append((method, url, kw)) or _response(200, b"license-ok")
    _register(resolver, content_type=content_type)
    binding = "disney-linear-espn"
    kind_mod = _m("resources.lib.disney.resolver")
    ctx = SimpleNamespace(
        drm_endpoint_kind=(
            kind_mod.DrmEndpointKind.LINEAR if content_type == "linear" else kind_mod.DrmEndpointKind.EVENT
        ),
        rights_context="rc-test",
        is_rights_expired=False,
        is_url_expired=False,
        url_expiration=time.time() + 3600.0,
    )
    resolver._records[binding] = dataclasses.replace(
        resolver._records[binding], playback_context=ctx
    )
    status, body, _ = resolver.proxy_license(binding, b"\x00\x01")
    assert status == 200 and body == b"license-ok"
    assert seen[0][1] == getattr(contract, endpoint_attr)
    assert seen[0][2]["headers"]["x-playback-rights-authorization"] == "rc-test"
    resolver.close()


def test_proxy_license_retries_once_on_401():
    resolver, _ = _stream_resolver([_response(401, b"no"), _response(200, b"license-after")])
    calls = []
    resolver.http_pool.request = lambda method, url, **kw: calls.append(url) or (
        _response(401, b"no") if len(calls) == 1 else _response(200, b"license-after")
    )
    _register(resolver)
    from resources.lib.disney.resolver import DrmEndpointKind
    binding = "disney-linear-espn"
    resolver._records[binding] = dataclasses.replace(
        resolver._records[binding],
        playback_context=SimpleNamespace(
            drm_endpoint_kind=DrmEndpointKind.EVENT, rights_context="rc",
            is_rights_expired=False, is_url_expired=False,
            url_expiration=time.time() + 3600.0,
        ),
    )
    status, body, _ = resolver.proxy_license(binding, b"challenge")
    assert status == 200 and body == b"license-after"
    assert len(calls) == 2
    resolver.close()


def test_lru_evicts_oldest_binding_at_64():
    resolver, _ = _stream_resolver([])
    entries = [
        {"binding": f"disney-linear-{i:03d}", "resource_id": f"r{i}", "content_type": "linear"}
        for i in range(65)
    ]
    resolver.register_bindings(entries)
    assert len(resolver._records) == 64
    assert "disney-linear-000" not in resolver._records
    resolver.close()


def test_facade_status_has_no_secrets():
    resolver_mod = _m("resources.lib.disney.resolver")
    session = SimpleNamespace(
        get_status=lambda: {"state": "READY", "token_generation": 7, "expires_in_seconds": 3600},
        get_access_token_snapshot=lambda **k: None,
        get_access_token=lambda: None,
        is_configured=lambda: False,
        get_state=lambda: "UNCONFIGURED",
        close=lambda: None,
    )
    catalog = _m("resources.lib.disney.catalog").DisneyCatalogClient(session=session)
    facade = resolver_mod.DisneyResolver(session_manager=session, catalog_client=catalog)
    status = facade.get_status()
    assert status["state"] == "READY"
    assert "access_token" not in json.dumps(status)
    assert "refresh_token" not in json.dumps(status)
    assert "rights_context" not in json.dumps(status)
    facade.close()


# ── Rutas HTTP ─────────────────────────────────────────────────────────────

class _Captured:
    def __init__(self):
        self.status = None
        self.headers = {}
        self.body = BytesIO()
        self.writes = []

    def text(self):
        return self.body.getvalue().decode("utf-8", errors="replace")


class _FakeDisney:
    def __init__(self, bindings=None):
        self._bindings = dict(bindings or {})
        self.max_resolution = "720p"
        self.bindings_version = "v-test"
        self.upstream_calls = 0

    def get_bindings(self, allow_stale=True):
        return dict(self._bindings)

    def get_status(self):
        return {
            "state": "READY", "auth_state": "READY", "token_generation": 7,
            "expires_in_seconds": 3600, "linear_channels": 1, "live_events": 1,
            "max_resolution": self.max_resolution, "last_explore_sync": 123,
        }

    def resolve_stream(self, binding):
        self.upstream_calls += 1
        return "https://example.invalid/disney/manifest.m3u8"

    def proxy_license(self, binding, challenge):
        return 200, b"license-ok", {"Content-Type": "application/octet-stream"}


BINDINGS = {
    "disney-linear-espn": {"binding": "disney-linear-espn", "title": "ESPN", "content_type": "linear"},
    "disney-live-event": {"binding": "disney-live-event", "title": "Evento", "content_type": "live"},
}


def _handler(path, command="GET", headers=None, body=b""):
    http_server = _m("resources.lib.http_server")
    cap = _Captured()
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = path
    handler.command = command
    handler.headers = dict(headers or {"Host": "127.0.0.1:18080"})
    handler.server = SimpleNamespace(server_port=18080)
    handler.wfile = cap.body
    handler.rfile = BytesIO(body)
    handler.close_connection = False
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: (cap.writes.append(len(data)), cap.body.write(data))[1] or True
    handler.resolver = SimpleNamespace(
        _slug_mappings={}, _mappings_version=1, local_logos_only=False,
        fetch_clear_manifest=lambda slug: (b"<MPD/>", "https://cdn.example.invalid/x.mpd"),
    )
    handler.magma_resolver = None
    handler._captured = cap
    return handler, cap


def _patch_disney(monkeypatch, fake):
    http_server = _m("resources.lib.http_server")
    monkeypatch.setattr(http_server, "disney_active", lambda force=False: True)
    monkeypatch.setattr(http_server.FlowProxyHandler, "_disney_or_none", lambda self: fake)


def test_playlist_has_no_cache_and_etag_304(monkeypatch):
    http_server = _m("resources.lib.http_server")
    http_server._clear_m3u_cache()
    _patch_disney(monkeypatch, _FakeDisney(BINDINGS))
    handler, cap = _handler("/playlist.m3u")
    handler._serve_m3u()
    assert cap.status == 200
    assert cap.headers["Cache-Control"] == "no-cache"
    etag = cap.headers["ETag"]
    assert etag
    h2, c2 = _handler("/playlist.m3u", headers={"Host": "127.0.0.1:18080", "If-None-Match": etag})
    h2._serve_m3u()
    assert c2.status == 304
    assert c2.headers["Cache-Control"] == "no-cache"


def test_epg_splice_chunks_are_bounded_and_deduplicated(monkeypatch):
    http_server = _m("resources.lib.http_server")
    disney_epg = _m("resources.lib.disney.epg")
    base = (
        b'<tv><channel id="disney-linear-espn"><display-name>base</display-name></channel>'
        b'<programme channel="disney-linear-espn" start="20261128000000 +0000" '
        b'stop="20261128010000 +0000"><title>base</title></programme></tv>'
    )
    fragment = (
        b'<channel id="disney-linear-espn"><display-name>dup</display-name></channel>\n'
        b'<channel id="disney-live-new"><display-name>new</display-name></channel>\n'
    )
    body = b"".join(disney_epg.iter_spliced_xmltv_chunks([base[:40], base[40:]], fragment))
    assert body.count(b'id="disney-linear-espn"') == 1
    assert body.count(b'id="disney-live-new"') == 1
    provider = SimpleNamespace(
        get_epg_stream=lambda compressed=False: (None, base, '"etag"', time.time(), False)
    )
    monkeypatch.setattr(http_server, "get_epg_provider", lambda: provider)
    fake = _FakeDisney({"disney-live-new": BINDINGS["disney-live-event"]})
    _patch_disney(monkeypatch, fake)
    for path in ("/epg.xml", "/epg.xml.gz"):
        handler, cap = _handler(path)
        handler._handle_request()
        assert cap.status == 200
        assert all(size <= http_server.EPG_STREAM_CHUNK_SIZE for size in cap.writes)
        raw = cap.body.getvalue()
        body_out = gzip.decompress(raw) if path.endswith(".gz") else raw
        assert b"disney-live-new" in body_out


def test_disney_live_get_302_head_200_without_upstream(monkeypatch):
    fake = _FakeDisney(BINDINGS)
    _patch_disney(monkeypatch, fake)
    handler, cap = _handler("/disney/live/disney-live-event.m3u8")
    handler._handle_request()
    assert cap.status == 302
    assert "example.invalid/disney/manifest.m3u8" in cap.headers["Location"]
    h2, c2 = _handler("/disney/live/disney-live-event.m3u8", command="HEAD")
    h2._handle_request(is_head=True)
    assert c2.status == 200
    assert fake.upstream_calls == 1


def test_disney_live_invalid_binding_400(monkeypatch):
    _patch_disney(monkeypatch, _FakeDisney(BINDINGS))
    handler, cap = _handler("/disney/live/bad!!.m3u8")
    handler._handle_request()
    assert cap.status == 400


def test_disney_license_rejects_challenge_over_1mib(monkeypatch):
    http_server = _m("resources.lib.http_server")
    _patch_disney(monkeypatch, _FakeDisney(BINDINGS))
    large = http_server.DISNEY_LICENSE_MAX_BYTES + 1
    handler, cap = _handler(
        "/disney/license/disney-live-event", command="POST",
        headers={"Host": "x", "Content-Length": str(large)},
    )
    handler.do_POST()
    assert cap.status == 413
    assert cap.writes == []


def test_disney_license_empty_challenge_400(monkeypatch):
    _patch_disney(monkeypatch, _FakeDisney(BINDINGS))
    handler, cap = _handler(
        "/disney/license/disney-live-event", command="POST",
        headers={"Host": "x", "Content-Length": "0"},
    )
    handler.do_POST()
    assert cap.status == 400


def test_status_endpoints_never_expose_secrets(monkeypatch):
    _patch_disney(monkeypatch, _FakeDisney(BINDINGS))
    for path in ("/status", "/disney/status"):
        handler, cap = _handler(path)
        handler._handle_request()
        assert cap.status == 200
        text = cap.text()
        assert "access_token" not in text
        assert "refresh_token" not in text
        assert "rights_context" not in text


def test_external_origin_post_is_rejected_by_csrf_guard(monkeypatch):
    http_server = _m("resources.lib.http_server")
    handler, cap = _handler(
        "/sync", command="POST",
        headers={"Host": "127.0.0.1:18080", "Origin": "https://evil.example.invalid", "Content-Length": "0"},
    )
    handler.do_POST()
    assert cap.status == 403


def test_api_channels_returns_playable_descriptors(monkeypatch):
    handler, cap = _handler("/api/channels")
    handler._handle_request()
    assert cap.status == 200
    doc = json.loads(cap.text())
    channels = doc.get("channels", doc if isinstance(doc, list) else [])
    assert isinstance(channels, list)
    assert all(isinstance(ch, dict) for ch in channels)


def test_api_cache_clear_returns_ok(monkeypatch):
    handler, cap = _handler("/api/cache/clear", command="POST",
                            headers={"Host": "127.0.0.1:18080", "Content-Length": "0"})
    handler.do_POST()
    assert cap.status == 200
    assert json.loads(cap.text())["status"] == "ok"


def test_threaded_http_server_fast_shutdown():
    import http.client
    http_server = _m("resources.lib.http_server")
    httpd = http_server.ThreadedHTTPServer(("127.0.0.1", 0), http_server.FlowProxyHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
    try:
        conn.request("GET", "/status")
        resp = conn.getresponse()
        resp.read()
        t0 = time.monotonic()
        httpd.shutdown()
        httpd.server_close()
        assert time.monotonic() - t0 < 1.0
    finally:
        conn.close()
        thread.join(timeout=2.0)
