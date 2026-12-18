"""Offline tests for Flow CDN token v2 + M11 session authentication (v2.0.6).

100 % mocked: no real credentials, no network, no secret files are read.  All
HTTP traffic is served by deterministic fake openers/pools.
"""

from __future__ import annotations

import base64
import importlib
import json
import logging
import os
import stat
import sys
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


# --------------------------------------------------------------------- helpers


def _make_jwt(exp: float) -> str:
    payload = {"exp": int(exp)}
    part = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return "header.%s.signature" % part.rstrip("=")


def _header(request, name: str):
    for key, value in request.headers.items():
        if str(key).lower() == name.lower():
            return value
    return None


class _FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.closed = False

    def read(self):
        return self.body

    def close(self):
        self.closed = True


class _FakeOpener:
    """Minimal urllib-opener replacement with a scripted response queue."""

    def __init__(self, responses=()):
        self.responses = list(responses)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if not self.responses:
            raise AssertionError("petición HTTP inesperada")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class _FakePool:
    """Recording pool compatible with FlowProxyResolver._http_pool."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if not self.responses:
            raise AssertionError("respuesta HTTP inesperada")
        return self.responses.pop(0)


def _credentials(tmp_path: Path, device_info=None) -> Path:
    path = tmp_path / "flow_credentials.json"
    path.write_text(
        json.dumps(
            {
                "userDeviceToken": "test-device-token-value",
                "profile": {"id": "test-profile"},
                "deviceInfo": device_info or {"model": "test-box"},
                "deviceId": "test-device-id",
                "user": {"id": "test-user-id"},
            }
        ),
        encoding="utf-8",
    )
    return path


# ------------------------------------------------------- normalize_flow_seed_url


def test_normalize_rewrites_cenc_and_enc_variants_to_enc():
    module = _m("resources.lib.flow_cdntoken")
    assert (
        module.normalize_flow_seed_url(
            "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_cenc/c.mpd"
        )
        == "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
    )
    assert (
        module.normalize_flow_seed_url(
            "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_cenc_wl/c.mpd"
        )
        == "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
    )
    assert (
        module.normalize_flow_seed_url(
            "https://chromecast.cvattv.com.ar/live/c/SA_Live_dash_enc_wl/c.mpd"
        )
        == "https://chromecast.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
    )


def test_normalize_strips_previous_cdntoken_and_keeps_other_query():
    module = _m("resources.lib.flow_cdntoken")
    normalized = module.normalize_flow_seed_url(
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc_wl/c.mpd"
        "?cdntoken=old&foo=bar"
    )
    assert normalized == (
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd?foo=bar"
    )


def test_normalize_leaves_non_flow_hosts_untouched():
    module = _m("resources.lib.flow_cdntoken")
    url = "https://example.invalid/live/c/SA_Live_dash_cenc/c.mpd?cdntoken=old"
    assert module.normalize_flow_seed_url(url) == url


def test_find_flow_credentials_path_prefers_environment(tmp_path, monkeypatch):
    module = _m("resources.lib.flow_cdntoken")
    path = _credentials(tmp_path)
    monkeypatch.setenv("FLOW_CREDENTIALS_PATH", str(path))
    assert module.find_flow_credentials_path() == path


# ---------------------------------------------------------- M11 session manager


def test_manager_constructor_only_reads_disk(tmp_path):
    module = _m("resources.lib.flow_cdntoken")

    class _ForbiddenOpener:
        def open(self, request, timeout=None):
            raise AssertionError("el constructor no debe hacer red")

    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=_ForbiddenOpener()
    )
    assert manager.get_status() == {"configured": True, "has_session": False}


def test_get_session_jwt_manually_follows_307_redirect(tmp_path, caplog):
    module = _m("resources.lib.flow_cdntoken")
    caplog.set_level(logging.DEBUG)
    session = _make_jwt(time.time() + 3600)
    redirected = "https://cdn.bo.flow.com.ar/users/node/0/api/v1/session/next"
    opener = _FakeOpener(
        [
            _FakeResponse(307, b"", {"Location": redirected}),
            _FakeResponse(
                200,
                json.dumps({"data": {"tokens": {"session": session}}}).encode("utf-8"),
            ),
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=opener
    )

    assert manager.get_session_jwt() == session
    assert len(opener.requests) == 2
    first, _ = opener.requests[0]
    second, _ = opener.requests[1]
    assert first.get_method() == "POST"
    assert second.get_method() == "POST"
    assert first.data is not None
    assert first.data == second.data
    assert second.full_url == redirected
    body = json.loads(first.data.decode("utf-8"))
    assert set(body) == {"userDeviceToken", "profile", "deviceInfo"}
    assert _header(first, "Origin") == module.FLOW_ORIGIN
    assert _header(first, "Referer") == module.FLOW_REFERER
    assert _header(first, "User-Agent") == module.USER_AGENT
    request_id = _header(first, "x-request-id")
    assert request_id.startswith("Flow|WEB|4.44.1|test-user-id|test-device-id|")
    assert manager.get_status() == {"configured": True, "has_session": True}

    # Cached session: no additional network call.
    assert manager.get_session_jwt() == session
    assert len(opener.requests) == 2
    assert session not in caplog.text


def test_stationary_credentials_use_stv_headers_in_base_headers(tmp_path):
    module = _m("resources.lib.flow_cdntoken")
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(
            tmp_path, device_info={"type": "stationary", "model": "SmartTV - SAMSUNG"}
        )
    )

    headers = manager._base_headers()
    assert headers["x-request-id"].startswith(
        "Flow|STV|4.44.4|test-user-id|test-device-id|"
    )
    assert headers["Origin"] == module.FLOW_STV_ORIGIN
    assert headers["Referer"] == module.FLOW_STV_REFERER
    assert module.FLOW_STV_ORIGIN == "https://smarttv.app.flow.com.ar"
    assert module.FLOW_STV_REFERER == "https://smarttv.app.flow.com.ar/"


def test_stationary_session_post_uses_stv_headers(tmp_path):
    module = _m("resources.lib.flow_cdntoken")
    session = _make_jwt(time.time() + 3600)
    opener = _FakeOpener(
        [
            _FakeResponse(
                200,
                json.dumps({"data": {"tokens": {"session": session}}}).encode("utf-8"),
            ),
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(
            tmp_path, device_info={"type": "stationary", "model": "SmartTV - SAMSUNG"}
        ),
        opener=opener,
    )

    assert manager.get_session_jwt() == session
    request, _ = opener.requests[0]
    assert request.get_method() == "POST"
    assert request.full_url == module.SESSION_URL
    assert _header(request, "x-request-id").startswith(
        "Flow|STV|4.44.4|test-user-id|test-device-id|"
    )
    assert _header(request, "Origin") == module.FLOW_STV_ORIGIN
    assert _header(request, "Referer") == module.FLOW_STV_REFERER
    body = json.loads(request.data.decode("utf-8"))
    assert body["deviceInfo"] == {"type": "stationary", "model": "SmartTV - SAMSUNG"}


def test_cloud_client_credentials_keep_web_headers(tmp_path):
    module = _m("resources.lib.flow_cdntoken")
    session = _make_jwt(time.time() + 3600)
    opener = _FakeOpener(
        [
            _FakeResponse(
                200,
                json.dumps({"data": {"tokens": {"session": session}}}).encode("utf-8"),
            ),
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(
            tmp_path, device_info={"type": "cloud_client", "model": "test-box"}
        ),
        opener=opener,
    )

    headers = manager._base_headers()
    assert headers["x-request-id"].startswith(
        "Flow|WEB|4.44.1|test-user-id|test-device-id|"
    )
    assert headers["Origin"] == module.FLOW_ORIGIN == "https://portal.app.flow.com.ar"
    assert headers["Referer"] == module.FLOW_REFERER == "https://portal.app.flow.com.ar/"

    assert manager.get_session_jwt() == session
    request, _ = opener.requests[0]
    assert _header(request, "x-request-id").startswith("Flow|WEB|4.44.1|")
    assert _header(request, "Origin") == "https://portal.app.flow.com.ar"
    assert _header(request, "Referer") == "https://portal.app.flow.com.ar/"


def test_get_session_jwt_accepts_top_level_tokens_dict(tmp_path):
    module = _m("resources.lib.flow_cdntoken")
    session = _make_jwt(time.time() + 3600)
    opener = _FakeOpener(
        [
            _FakeResponse(
                200,
                json.dumps({"tokens": {"session": session}}).encode("utf-8"),
            ),
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=opener
    )
    assert manager.get_session_jwt() == session
    assert manager.get_status() == {"configured": True, "has_session": True}


def test_get_cdn_token_refreshes_session_on_401_and_hides_secrets(
    tmp_path, caplog
):
    module = _m("resources.lib.flow_cdntoken")
    caplog.set_level(logging.DEBUG)
    session_one = _make_jwt(time.time() + 3600)
    session_two = _make_jwt(time.time() + 7200)
    raw_token = "raw+token/value=="
    opener = _FakeOpener(
        [
            _FakeResponse(401, b'{"error":"unauthorized"}'),
            _FakeResponse(
                200,
                json.dumps({"data": {"tokens": {"session": session_two}}}).encode(
                    "utf-8"
                ),
            ),
            _FakeResponse(200, json.dumps({"token": raw_token}).encode("utf-8")),
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=opener
    )
    manager._session_jwt = session_one
    manager._session_exp = time.time() + 3600

    token = manager.get_cdn_token(
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_cenc_wl/c.mpd"
    )
    assert token == raw_token
    assert len(opener.requests) == 3

    cdn_first, _ = opener.requests[0]
    session_refresh, _ = opener.requests[1]
    cdn_second, _ = opener.requests[2]
    assert cdn_first.get_method() == "GET"
    assert _header(cdn_first, "Authorization") == "Bearer %s" % session_one
    assert session_refresh.get_method() == "POST"
    assert _header(cdn_second, "Authorization") == "Bearer %s" % session_two
    assert "path=https%3A%2F%2Fcdn.cvattv.com.ar%2Flive%2Fc%2FSA_Live_dash_enc%2Fc.mpd" in (
        cdn_first.full_url
    )
    assert session_one not in caplog.text
    assert session_two not in caplog.text
    assert raw_token not in caplog.text
    assert "unauthorized" not in caplog.text


def test_sign_seed_url_appends_raw_cdntoken_without_encoding(tmp_path):
    module = _m("resources.lib.flow_cdntoken")
    session = _make_jwt(time.time() + 3600)
    raw_token = "raw+token/value=="
    opener = _FakeOpener(
        [_FakeResponse(200, json.dumps({"token": raw_token}).encode("utf-8"))]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=opener
    )
    manager._session_jwt = session
    manager._session_exp = time.time() + 3600

    signed = manager.sign_seed_url(
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc_wl/c.mpd?cdntoken=old"
    )
    assert signed == (
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
        "?cdntoken=raw+token/value=="
    )
    assert "%2B" not in signed


# -------------------------------------------------------------- FlowProxyResolver


def test_resolve_uncached_uses_cdntoken_origin_and_referer(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    provider_calls = []
    resolver = flow_proxy.FlowProxyResolver(
        prefer_fhd_wl=False,
        cdntoken_provider=lambda url: provider_calls.append(url) or "fake+cdntoken==",
    )
    resolver._slug_mappings = {
        "canal": {"seed_rel": "live/c/SA_Live_dash_enc/c.mpd"}
    }
    resolver._http_pool = _FakePool(
        [
            SimpleNamespace(
                status=302,
                headers={
                    "Location": (
                        "https://edge.example.invalid/tok_fake/live/c/"
                        "SA_Live_dash_enc/c.mpd"
                    )
                },
                body=b"",
            )
        ]
    )

    url = resolver.resolve_stream("canal")
    assert url == (
        "https://edge.example.invalid/tok_fake/live/c/SA_Live_dash_enc/c.mpd"
    )
    method, seed_url, kwargs = resolver._http_pool.calls[0]
    assert method == "HEAD"
    assert seed_url == (
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
        "?cdntoken=fake+cdntoken=="
    )
    assert provider_calls == [
        "https://cdn.cvattv.com.ar/live/c/SA_Live_dash_enc/c.mpd"
    ]
    headers = kwargs["headers"]
    assert headers["User-Agent"] == flow_proxy.USER_AGENT
    assert headers["Origin"] == "https://portal.app.flow.com.ar"
    assert headers["Referer"] == "https://portal.app.flow.com.ar/"


def test_resolve_uncached_promotes_enc_seed_to_fhd_wl(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(
        prefer_fhd_wl=True,
        cdntoken_provider=lambda url: "fake-cdntoken",
    )
    resolver._slug_mappings = {
        "canal": {"seed_rel": "live/c/SA_Live_dash_enc/c.mpd"}
    }
    mpd = (
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">'
        b'<Representation width="1920" height="1080"/></MPD>'
    )
    resolver._http_pool = _FakePool(
        [
            SimpleNamespace(
                status=302,
                headers={
                    "Location": (
                        "https://edge.example.invalid/tok_fake/live/c/"
                        "SA_Live_dash_enc/c.mpd"
                    )
                },
                body=b"",
            ),
            SimpleNamespace(status=206, headers={}, body=mpd),
        ]
    )

    url = resolver.resolve_stream("canal")
    assert url.endswith("/SA_Live_dash_enc_wl/c.mpd")
    assert len(resolver._http_pool.calls) == 2
    probe_method, probe_url, probe_kwargs = resolver._http_pool.calls[1]
    assert probe_method == "GET"
    assert "/SA_Live_dash_enc_wl/" in probe_url
    assert probe_kwargs["headers"]["Origin"] == "https://portal.app.flow.com.ar"
    assert probe_kwargs["headers"]["Referer"] == "https://portal.app.flow.com.ar/"


def test_reload_credentials_clears_cache_and_backoff(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(
        prefer_fhd_wl=False, cdntoken_provider=lambda url: None
    )
    resolver._channel_cache = {"canal": ("https://example.invalid/x.mpd", 1.0)}
    resolver._seed_backoff_until = 123.0
    reloaded = []
    monkeypatch.setattr(
        resolver._cdntoken_manager,
        "reload",
        lambda: reloaded.append(True) or True,
    )

    assert resolver.reload_credentials() is True
    assert resolver._channel_cache == {}
    assert resolver._seed_backoff_until == 0.0
    assert reloaded == [True]


def test_restore_playback_profile_supports_cenc_and_enc_sources():
    flow_proxy = _m("resources.lib.flow_proxy")
    restore = flow_proxy.FlowProxyResolver._restore_playback_profile

    enc_location = (
        "https://edge.example.invalid/tok_fake/live/c/"
        "SA_Live_dash_enc/c.mpd"
    )
    assert restore(
        enc_location,
        "live/c/SA_Live_dash_enc/c.mpd",
        "live/c/SA_Live_dash_cenc/c.mpd",
    ).endswith("/SA_Live_dash_cenc/c.mpd")

    cenc_location = (
        "https://edge.example.invalid/tok_fake/live/c/"
        "SA_Live_dash_cenc/c.mpd"
    )
    assert restore(
        cenc_location,
        "live/c/SA_Live_dash_cenc/c.mpd",
        "live/c/SA_Live_dash_enc/c.mpd",
    ).endswith("/SA_Live_dash_enc/c.mpd")


def test_api_cache_clear_resets_channel_cache_and_backoff():
    http_server = _m("resources.lib.http_server")
    resolver = SimpleNamespace(
        _channel_cache={"canal": ("https://example.invalid/x.mpd", 1.0)},
        _seed_backoff_until=99.0,
    )
    cap = SimpleNamespace(status=None, headers={}, body=BytesIO())
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = "/api/cache/clear"
    handler.command = "POST"
    handler.headers = {
        "Host": "127.0.0.1:18080",
        "Content-Length": "0",
    }
    handler.rfile = BytesIO(b"")
    handler.wfile = cap.body
    handler.close_connection = False
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: cap.body.write(data) or True
    handler.resolver = resolver

    handler.do_POST()
    assert cap.status == 200
    assert json.loads(cap.body.getvalue().decode("utf-8"))["status"] == "ok"
    assert resolver._channel_cache == {}
    assert resolver._seed_backoff_until == 0.0


def test_status_exposes_flow_auth_without_secrets(monkeypatch):
    http_server = _m("resources.lib.http_server")
    device_profile = _m("resources.lib.device_profile")

    class _StatusResolver:
        _slug_mappings = {"canal": {"seed_rel": "live/c/SA_Live_dash_enc/c.mpd"}}
        local_logos_only = False
        prefer_fhd_wl = False

        def get_auth_status(self):
            return {"configured": True, "has_session": True}

    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(
        http_server, "get_default_vault", lambda: SimpleNamespace(_keys={})
    )
    monkeypatch.setattr(
        http_server,
        "get_cached_drm_capabilities",
        lambda *a, **k: {
            "widevine_level": "L1",
            "clearkey_available": True,
            "inputstream_adaptive": True,
        },
    )
    monkeypatch.setattr(
        device_profile,
        "get_device_profile",
        lambda *a, **k: SimpleNamespace(
            tier="balanced", subprofile="", mode_source="auto"
        ),
    )
    monkeypatch.setattr(
        device_profile,
        "get_hardware_info",
        lambda *a, **k: SimpleNamespace(
            ram_mib=2048,
            cma_mib=0,
            spoofed_ram=False,
            platform="linux",
            arch="x86_64",
            bits=64,
        ),
    )

    cap = SimpleNamespace(status=None, headers={}, body=BytesIO())
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = "/status"
    handler.command = "GET"
    handler.headers = {"Host": "127.0.0.1:18080"}
    handler.server = SimpleNamespace(
        server_port=18080, server_address=("127.0.0.1", 18080)
    )
    handler.wfile = cap.body
    handler.rfile = BytesIO()
    handler.close_connection = False
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: cap.body.write(data) or True
    handler.resolver = _StatusResolver()
    handler.magma_resolver = SimpleNamespace(get_channels=lambda: {})

    handler._handle_request()
    assert cap.status == 200
    raw = cap.body.getvalue().decode("utf-8")
    data = json.loads(raw)
    assert data["flow_auth"] == {"configured": True, "has_session": True}
    assert "Authorization" not in raw
    assert "Bearer" not in raw
    assert "test-device-token" not in raw


def test_resolve_uncached_normalizes_cenc_playback_to_enc():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(
        prefer_fhd_wl=False,
        cdntoken_provider=lambda url: "fake-cdntoken",
    )
    resolver._slug_mappings = {
        "tyc-sports": {"seed_rel": "live/c7eds/TyCSport/SA_Live_dash_cenc/TyCSport.mpd"}
    }
    resolver._http_pool = _FakePool(
        [
            SimpleNamespace(
                status=302,
                headers={
                    "Location": (
                        "https://edge.example.invalid/tok_fake/live/c7eds/"
                        "TyCSport/SA_Live_dash_enc/TyCSport.mpd"
                    )
                },
                body=b"",
            )
        ]
    )

    url = resolver.resolve_stream("tyc-sports")
    assert url.endswith("/SA_Live_dash_enc/TyCSport.mpd")
    assert "SA_Live_dash_cenc" not in url


def test_resolve_uncached_promotes_cenc_mapping_to_fhd_wl():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(
        prefer_fhd_wl=True,
        cdntoken_provider=lambda url: "fake-cdntoken",
    )
    resolver._slug_mappings = {
        "tyc-sports": {"seed_rel": "live/c7eds/TyCSport/SA_Live_dash_cenc/TyCSport.mpd"}
    }
    mpd = (
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">'
        b'<Representation width="1920" height="1080"/></MPD>'
    )
    resolver._http_pool = _FakePool(
        [
            SimpleNamespace(
                status=302,
                headers={
                    "Location": (
                        "https://edge.example.invalid/tok_fake/live/c7eds/"
                        "TyCSport/SA_Live_dash_enc/TyCSport.mpd"
                    )
                },
                body=b"",
            ),
            SimpleNamespace(status=206, headers={}, body=mpd),
        ]
    )

    url = resolver.resolve_stream("tyc-sports")
    assert url.endswith("/SA_Live_dash_enc_wl/TyCSport.mpd")


def test_session_jwt_persisted_0600_and_reloaded_across_instances(tmp_path):
    module = _m("resources.lib.flow_cdntoken")

    class _ForbiddenOpener:
        def open(self, request, timeout=None):
            raise AssertionError("no debería hacer red cuando la sesión cacheada es válida")

    cred_path = _credentials(tmp_path)
    session = _make_jwt(time.time() + 3600)
    opener = _FakeOpener(
        [
            _FakeResponse(
                200,
                json.dumps({"data": {"tokens": {"session": session}}}).encode("utf-8"),
            )
        ]
    )
    first = module.FlowCdnTokenManager(credentials_path=cred_path, opener=opener)
    assert first.get_session_jwt() == session

    cache_path = tmp_path / "flow_session_cache.json"
    assert cache_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600
    saved_cache_bytes = cache_path.read_bytes()

    second = module.FlowCdnTokenManager(
        credentials_path=cred_path, opener=_ForbiddenOpener()
    )
    assert second.get_session_jwt() == session
    assert second.get_status() == {"configured": True, "has_session": True}

    first.reload()
    assert not cache_path.exists()

    new_creds = json.loads(cred_path.read_text(encoding="utf-8"))
    new_creds["userDeviceToken"] = "different-device-token-value"
    cred_path.write_text(json.dumps(new_creds), encoding="utf-8")
    cache_path.write_bytes(saved_cache_bytes)

    third = module.FlowCdnTokenManager(
        credentials_path=cred_path, opener=_ForbiddenOpener()
    )
    assert third.get_status()["has_session"] is False


def test_session_403_logs_error_code_without_leaking_body(tmp_path, caplog):
    module = _m("resources.lib.flow_cdntoken")
    caplog.set_level(logging.WARNING)
    opener = _FakeOpener(
        [
            _FakeResponse(
                403,
                json.dumps(
                    {"errors": [{"code": 4110, "message": "secret-msg-token"}]}
                ).encode("utf-8"),
            )
        ]
    )
    manager = module.FlowCdnTokenManager(
        credentials_path=_credentials(tmp_path), opener=opener
    )

    assert manager.get_session_jwt() is None
    assert "code=4110" in caplog.text
    assert "secret-msg-token" not in caplog.text
