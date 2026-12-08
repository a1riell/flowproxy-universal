"""Batería 1D — Resolver [17] MAGMA: protocolo Dalvik, caché y endpoints.

100 % offline: el pool HTTP es falso y los endpoints se ejercitan con handlers
sintéticos (sin sockets).  Los módulos bajo test se importan de forma diferida.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
import threading
from collections import OrderedDict
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

LIB_DIR = _PROJECT_ROOT / "resources" / "lib"
_MODULES: dict = {}


def _m(dotted: str):
    if dotted not in _MODULES:
        _MODULES[dotted] = importlib.import_module(dotted)
    return _MODULES[dotted]


SIGNED_URL = "http://tv.m3uts.xyz/stream/secure/tok_offline/635.m3u8"
DALVIK_UA = "Dalvik/2.1.0 (Linux; U; Android 11; Android TV Build/R)"
LOGO_SLUG = "magma-los-simpsons"
LOGO_URL = "https://i.tvcluboficial.invalid/lossimpsons.png"
PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"offline-png-payload"


def _json(name):
    return json.loads((LIB_DIR / name).read_text(encoding="utf-8"))


class RecordingPool:
    """Pool falso con respuestas encoladas y hook de sincronización."""

    def __init__(self, responses=None, on_request=None):
        self.calls = []
        self._responses = list(responses or [])
        self._on_request = on_request
        self.closed = False

    def request(self, method, url, headers=None, timeout=None, max_bytes=None,
                follow_redirects=False, body=None, **kwargs):
        self.calls.append(SimpleNamespace(
            method=method, url=url, headers=dict(headers or {}), timeout=timeout,
            max_bytes=max_bytes, follow_redirects=follow_redirects, body=body,
        ))
        if self._on_request is not None:
            return self._on_request(len(self.calls))
        if self._responses:
            return self._responses.pop(0)
        return _response(200, SIGNED_URL.encode("utf-8"))

    def close(self):
        self.closed = True


def _response(status, body=b"", headers=None):
    utils = _m("resources.lib.utils")
    return utils.HttpResponse(status=status, headers=headers or {}, body=body)


def _resolver(pool=None, ttl=45.0, monkeypatch=None):
    magma_module = _m("resources.lib.magma_resolver")
    if monkeypatch is not None:
        monkeypatch.setattr(magma_module, "get_addon_setting", lambda key, default="": default)
    return magma_module.MagmaResolver(
        http_pool=pool if pool is not None else RecordingPool(),
        cache_ttl_seconds=ttl,
    )


def _handler(magma, flow=None):
    http_server = _m("resources.lib.http_server")
    return type("MagmaTestHandler", (http_server.FlowProxyHandler,), {
        "magma_resolver": magma,
        "resolver": flow if flow is not None else SimpleNamespace(_slug_mappings={}),
    })


def _plain_handler(path, magma, flow=None, command="GET", headers=None, body=b""):
    http_server = _m("resources.lib.http_server")
    cap = SimpleNamespace(status=None, headers={}, body=BytesIO(), writes=[])
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = path
    handler.command = command
    handler.headers = dict(headers or {"Host": "127.0.0.1:18080"})
    handler.server = SimpleNamespace(server_port=18080)
    handler.wfile = cap.body
    handler.rfile = BytesIO(body)
    handler.close_connection = False
    handler.magma_resolver = magma
    handler.resolver = flow if flow is not None else SimpleNamespace(_slug_mappings={})
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: (cap.writes.append(len(data)), cap.body.write(data))[1] or True
    handler._captured = cap
    return handler, cap


# ── Catálogo aislado ───────────────────────────────────────────────────────

def test_magma_catalog_is_isolated_and_complete(monkeypatch):
    channels = _json("magma_channels.json")
    flow = _json("slug_mappings.json")
    resolver = _resolver(monkeypatch=monkeypatch)
    enabled = resolver.get_channels()
    expected_disabled = {
        "magma-south-park",
        "magma-breaking-bad",
        "magma-dr-house",
        "magma-el-pajaro-loco-2",
        "magma-fear-the-walking-dead",
        "magma-futurama",
        "magma-greys-anatomy",
        "magma-la-vaca-y-elpollito",
        "magma-neon-genesis-evangelion",
        "magma-samurai-x",
    }
    expected_cine247 = {
        "magma-marvel": "176",
        "magma-accion": "158",
        "magma-infantil": "170",
        "magma-comedia-2": "163",
        "magma-infantil-sagas": "172",
        "magma-accion-sagas": "159",
        "magma-comedia": "161",
        "magma-zombies": "184",
        "magma-romance": "179",
        "magma-ficcion-fantasia": "166",
        "magma-cine-de-terror": "181",
        "magma-zona-accion-24-7-sagas": "160",
    }
    disabled = {k for k, v in channels.items() if v.get("enabled") is False}
    assert len(channels) == 63
    assert disabled == expected_disabled
    assert len(enabled) == 53
    assert set(enabled) == set(channels) - expected_disabled
    for slug, lava_id in expected_cine247.items():
        assert slug in enabled
        assert str(enabled[slug]["lava_id"]) == lava_id
        assert enabled[slug]["tvg_logo"] == "https://i.tvcluboficial.com/cine247.png"
    assert not (set(channels) & set(flow))
    assert all(meta.get("group_title") == "[17] MAGMA" for meta in channels.values())


def test_magma_catalog_entries_have_logo_and_lava_id(monkeypatch):
    channels = _json("magma_channels.json")
    assert all(str(meta["tvg_logo"]).startswith("https://") for meta in channels.values())
    assert all(str(meta["lava_id"]).strip() for meta in channels.values())
    assert channels["magma-ironman"]["tvg_logo"].endswith("/ironman.png")


def test_magma_disabled_toggle_hides_all_channels(monkeypatch):
    magma_module = _m("resources.lib.magma_resolver")
    monkeypatch.setattr(magma_module, "get_addon_setting", lambda key, default="": "false" if key == "magma_enabled" else default)
    resolver = magma_module.MagmaResolver(http_pool=RecordingPool())
    assert resolver.enabled is False
    # Con el toggle apagado, ningún streams [17] debe resolverse.
    with pytest.raises(RuntimeError):
        resolver.resolve_stream(LOGO_SLUG)


def test_magma_enabled_toggle_exposes_53_channels(monkeypatch):
    magma_module = _m("resources.lib.magma_resolver")
    monkeypatch.setattr(magma_module, "get_addon_setting", lambda key, default="": "true" if key == "magma_enabled" else default)
    resolver = magma_module.MagmaResolver(http_pool=RecordingPool())
    assert resolver.enabled is True
    assert len(resolver.get_channels()) == 53


def test_magma_stream_headers_use_player_user_agent(monkeypatch):
    resolver = _resolver(monkeypatch=monkeypatch)
    headers = resolver.get_stream_headers()
    assert "Magma%20Player/10" in headers
    assert "X-App=ps" in headers


def test_get_logo_url_only_returns_https(monkeypatch):
    resolver = _resolver(monkeypatch=monkeypatch)
    assert resolver.get_logo_url(LOGO_SLUG).startswith("https://")
    assert resolver.get_logo_url("magma-no-existe") is None


# ── Protocolo Dalvik POST ──────────────────────────────────────────────────

def test_resolve_stream_posts_dalvik_headers_and_form_body(monkeypatch):
    pool = RecordingPool()
    resolver = _resolver(pool, monkeypatch=monkeypatch)
    lava_id = str(_json("magma_channels.json")[LOGO_SLUG]["lava_id"])
    assert resolver.resolve_stream(LOGO_SLUG) == SIGNED_URL
    assert len(pool.calls) == 1
    call = pool.calls[0]
    assert call.method == "POST"
    assert call.url.endswith(f"/stream/gen/{lava_id}")
    assert call.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert call.headers["User-Agent"] == DALVIK_UA
    assert call.body == f"id={lava_id}&cast=false&device=3db485a932e81c10&code=".encode("utf-8")
    assert call.follow_redirects is False
    assert call.max_bytes is not None and call.max_bytes > 0


def test_resolve_stream_follows_302_at_http_layer(monkeypatch):
    """El protocolo Dalvik devuelve 302 -> Location; el pool debe seguirlo."""
    pool = RecordingPool([_response(302, b"", {"Location": SIGNED_URL})])
    resolver = _resolver(pool, monkeypatch=monkeypatch)
    assert resolver.resolve_stream(LOGO_SLUG) == SIGNED_URL
    assert pool.calls[0].method == "POST"
    assert pool.calls[0].follow_redirects is False


@pytest.mark.parametrize("status, body", [
    (404, b"not found"),
    (503, b"unavailable"),
    (200, b""),
    (200, b"not-a-url"),
    (200, b"ftp://tv.m3uts.xyz/x.m3u8"),
    (200, b"http://tv.m3uts.xyz/x.m3u8\r\nInjected: 1"),
])
def test_upstream_failures_raise_runtime_error(monkeypatch, status, body):
    resolver = _resolver(RecordingPool([_response(status, body)]), monkeypatch=monkeypatch)
    with pytest.raises(RuntimeError):
        resolver.resolve_stream(LOGO_SLUG)


def test_unknown_slug_raises_value_error_without_http(monkeypatch):
    pool = RecordingPool()
    with pytest.raises(ValueError):
        _resolver(pool, monkeypatch=monkeypatch).resolve_stream("magma-no-existe")
    assert pool.calls == []


# ── Caché LRU TTL y single-flight ──────────────────────────────────────────

def test_cache_45s_skips_http_until_expiry(monkeypatch):
    magma_module = _m("resources.lib.magma_resolver")
    clock = [1000.0]
    monkeypatch.setattr(magma_module.time, "monotonic", lambda: clock[0])
    pool = RecordingPool()
    resolver = _resolver(pool, ttl=45.0, monkeypatch=monkeypatch)
    assert resolver.resolve_stream(LOGO_SLUG) == SIGNED_URL
    clock[0] += 44.0
    assert resolver.resolve_stream(LOGO_SLUG) == SIGNED_URL
    assert len(pool.calls) == 1
    clock[0] += 2.0  # 46 s > 45 s
    assert resolver.resolve_stream(LOGO_SLUG) == SIGNED_URL
    assert len(pool.calls) == 2


def test_cache_is_lru_by_lava_id(monkeypatch):
    magma_module = _m("resources.lib.magma_resolver")
    clock = [1000.0]
    monkeypatch.setattr(magma_module.time, "monotonic", lambda: clock[0])
    pool = RecordingPool()
    resolver = _resolver(pool, monkeypatch=monkeypatch)
    channels = _json("magma_channels.json")
    slugs = list(channels)[:2]
    resolver.resolve_stream(slugs[0])
    resolver.resolve_stream(slugs[1])
    resolver.resolve_stream(slugs[0])  # reinserta como más reciente
    assert list(resolver._url_cache)[0] != list(resolver._url_cache)[1]
    assert list(resolver._url_cache)[-1] == str(channels[slugs[0]]["lava_id"])


def test_clear_cache_and_reload_increment_version(monkeypatch):
    resolver = _resolver(monkeypatch=monkeypatch)
    resolver.resolve_stream(LOGO_SLUG)
    assert resolver._url_cache
    before = resolver._channels_version
    assert resolver.reload() == 63
    assert resolver._channels_version == before + 1
    assert resolver._url_cache == {}


def test_single_flight_per_lava_id_with_five_threads(monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def _on_request(_count):
        entered.set()
        assert release.wait(timeout=4.0), "pool falso nunca liberado"
        return _response(200, SIGNED_URL.encode("utf-8"))

    pool = RecordingPool(on_request=_on_request)
    resolver = _resolver(pool, ttl=60.0, monkeypatch=monkeypatch)
    results, errors = [], []

    def _worker():
        try:
            results.append(resolver.resolve_stream(LOGO_SLUG))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, daemon=True) for _ in range(5)]
    for thread in threads:
        thread.start()
    assert entered.wait(timeout=4.0)
    release.set()
    for thread in threads:
        thread.join(timeout=4.0)
        assert not thread.is_alive()
    assert errors == []
    assert results == [SIGNED_URL] * 5
    assert len(pool.calls) == 1


def test_close_only_closes_owned_pool(monkeypatch):
    injected = RecordingPool()
    resolver = _resolver(injected, monkeypatch=monkeypatch)
    resolver.close()
    assert injected.closed is False  # pool inyectado: no lo posee
    magma_module = _m("resources.lib.magma_resolver")
    own = magma_module.MagmaResolver(http_pool=None)
    own.close()
    assert own._http_pool is not None


# ── Endpoints HTTP sintéticos ──────────────────────────────────────────────

SAMPLE_M3U8 = (
    b"#EXTM3U\n"
    b"#EXT-X-VERSION:3\n"
    b'#EXT-X-KEY:METHOD=AES-128,URI="keys/k1.key"\n'
    b'#EXT-X-MAP:URI="https://cdn.tvcluboficial.com/init.mp4"\n'
    b"#EXTINF:6.0,\n"
    b"seg_001.ts\n"
    b"#EXTINF:6.0,\n"
    b"http://edge.m3uts.xyz/live/seg_002.ts?tok=abc\n"
)


def test_magma_stream_endpoint_get_and_head_return_200_rewritten_m3u8(monkeypatch):
    import urllib.parse

    pool = RecordingPool([
        _response(200, SIGNED_URL.encode("utf-8")),
        _response(200, SAMPLE_M3U8),
    ])
    resolver = _resolver(pool, monkeypatch=monkeypatch)
    for command in ("GET", "HEAD"):
        if command == "HEAD":
            pool._responses.append(_response(200, SAMPLE_M3U8))
        handler, cap = _plain_handler(
            f"/kodi/magma/{LOGO_SLUG}.m3u8", resolver, command=command
        )
        handler._handle_request(is_head=(command == "HEAD"))
        assert cap.status == 200
        assert cap.headers["Content-Type"] == "application/vnd.apple.mpegurl; charset=utf-8"
        assert cap.headers["Cache-Control"] == "no-cache, no-store"
        assert cap.headers["Access-Control-Allow-Origin"] == "*"
        if command == "GET":
            body = cap.body.getvalue().decode("utf-8")
            assert "http://127.0.0.1:18080/kodi/magma/seg?u=" in body
            exp_rel = urllib.parse.quote("http://tv.m3uts.xyz/stream/secure/tok_offline/seg_001.ts", safe="")
            exp_abs = urllib.parse.quote("http://edge.m3uts.xyz/live/seg_002.ts?tok=abc", safe="")
            exp_key = urllib.parse.quote("http://tv.m3uts.xyz/stream/secure/tok_offline/keys/k1.key", safe="")
            exp_map = urllib.parse.quote("https://cdn.tvcluboficial.com/init.mp4", safe="")
            assert f"http://127.0.0.1:18080/kodi/magma/seg?u={exp_rel}" in body
            assert f"http://127.0.0.1:18080/kodi/magma/seg?u={exp_abs}" in body
            assert f'URI="http://127.0.0.1:18080/kodi/magma/seg?u={exp_key}"' in body
            assert f'URI="http://127.0.0.1:18080/kodi/magma/seg?u={exp_map}"' in body
        else:
            assert cap.body.getvalue() == b""


@pytest.mark.parametrize("bad_body", [
    b"",
    b"#EXTM3U\n#EXT-X-ENDLIST\n",
    b"#EXTM3U\n#EXTINF:5.0,\nhttp://tv.m3uts.xyz/videos/magma_playstore.ts\n",
    b"#EXTM3U\n#EXTINF:5.0,\n/videos/MAGMA_EXPIRED/video.ts\n",
    b"#EXTM3U\n#EXTINF:5.0,\nhttp://169.254.169.254/latest/meta-data/\n",
])
def test_magma_blocked_or_empty_playlist_returns_503_and_evicts_cache(monkeypatch, bad_body):
    pool = RecordingPool([
        _response(200, SIGNED_URL.encode("utf-8")),
        _response(200, bad_body),
    ])
    resolver = _resolver(pool, monkeypatch=monkeypatch)
    handler, cap = _plain_handler(f"/kodi/magma/{LOGO_SLUG}.m3u8", resolver)
    handler._handle_request()
    assert cap.status == 503
    assert resolver._url_cache == {}


def test_magma_segment_allowlist_and_ssrf_403(monkeypatch):
    magma_module = _m("resources.lib.magma_resolver")
    assert magma_module.is_allowed_magma_segment_url("http://tv.m3uts.xyz/seg.ts") is True
    assert magma_module.is_allowed_magma_segment_url("https://cdn.tvcluboficial.com/seg.ts") is True
    assert magma_module.is_allowed_magma_segment_url("http://user@tv.m3uts.xyz/seg.ts") is False
    assert magma_module.is_allowed_magma_segment_url("http://169.254.169.254/latest") is False
    assert magma_module.is_allowed_magma_segment_url("http://evilm3uts.xyz/seg.ts") is False
    assert magma_module.is_allowed_magma_segment_url("ftp://tv.m3uts.xyz/seg.ts") is False
    assert magma_module.is_allowed_magma_segment_url("http://tv.m3uts.xyz/seg.ts\r\nX: 1") is False

    resolver = _resolver(monkeypatch=monkeypatch)
    for bad_u in (
        "http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data",
        "http%3A%2F%2Fuser%40tv.m3uts.xyz%2Fseg.ts",
        "http%3A%2F%2Fevilm3uts.xyz%2Fseg.ts",
        "",
    ):
        handler, cap = _plain_handler(f"/kodi/magma/seg?u={bad_u}", resolver)
        handler._handle_request()
        assert cap.status == 403


def test_magma_segment_proxy_streams_chunks_and_closes_upstream(monkeypatch):
    import urllib.parse

    magma_module = _m("resources.lib.magma_resolver")
    payload = b"TSPKT" * 10000  # > 32 KiB
    closed = []

    class _FakeStream:
        def __init__(self, data, headers=None):
            self._buf = BytesIO(data)
            self.status = 200
            self.headers = headers or {"Content-Type": "video/mp2t", "Content-Length": str(len(data))}

        def read(self, n=-1):
            return self._buf.read(n)

        def close(self):
            closed.append(True)

    seen_reqs = []

    class _FakeOpener:
        def open(self, req, timeout=None):
            seen_reqs.append((req.full_url, dict(req.header_items()), timeout))
            return _FakeStream(payload)

    monkeypatch.setattr(magma_module.urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    resolver = _resolver(monkeypatch=monkeypatch)
    seg_url = "http://edge.m3uts.xyz/live/seg_001.ts?tok=1"
    handler, cap = _plain_handler(
        f"/kodi/magma/seg?u={urllib.parse.quote(seg_url, safe='')}", resolver
    )
    handler._handle_request()
    assert cap.status == 200
    assert cap.headers["Content-Type"] == "video/mp2t"
    assert cap.body.getvalue() == payload
    assert len(cap.writes) >= 2
    assert closed == [True]
    assert seen_reqs and seen_reqs[0][0] == seg_url
    hdrs_lower = {k.lower(): v for k, v in seen_reqs[0][1].items()}
    assert hdrs_lower["user-agent"] == "Magma Player/10"
    assert hdrs_lower["x-app"] == "ps"


def test_magma_segment_redirect_to_blocked_marker_returns_503(monkeypatch):
    import urllib.parse

    magma_module = _m("resources.lib.magma_resolver")

    class _RedirectStream:
        def __init__(self, status, loc):
            self.status = status
            self.headers = {"Location": loc}

        def close(self):
            pass

    class _FakeOpener:
        def open(self, req, timeout=None):
            return _RedirectStream(302, "http://tv.m3uts.xyz/videos/magma_expired/msg.ts")

    monkeypatch.setattr(magma_module.urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    resolver = _resolver(monkeypatch=monkeypatch)
    seg_url = "http://tv.m3uts.xyz/live/seg_001.ts"
    handler, cap = _plain_handler(
        f"/kodi/magma/seg?u={urllib.parse.quote(seg_url, safe='')}", resolver
    )
    handler._handle_request()
    assert cap.status == 503


def test_magma_segment_post_header_disconnect_ignored_cleanly(monkeypatch):
    import urllib.parse

    magma_module = _m("resources.lib.magma_resolver")
    closed = []

    class _FakeStream:
        def __init__(self):
            self.status = 200
            self.headers = {"Content-Type": "video/mp2t"}
            self.reads = 0

        def read(self, n=-1):
            self.reads += 1
            if self.reads == 1:
                return b"first-chunk"
            raise BrokenPipeError("client disconnected")

        def close(self):
            closed.append(True)

    class _FakeOpener:
        def open(self, req, timeout=None):
            return _FakeStream()

    monkeypatch.setattr(magma_module.urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    resolver = _resolver(monkeypatch=monkeypatch)
    seg_url = "http://tv.m3uts.xyz/live/seg_002.ts"
    handler, cap = _plain_handler(
        f"/kodi/magma/seg?u={urllib.parse.quote(seg_url, safe='')}", resolver
    )
    handler._handle_request()
    assert cap.status == 200
    assert cap.body.getvalue() == b"first-chunk"
    assert handler.close_connection is True
    assert closed == [True]


def test_magma_endpoint_maps_errors_to_http_status(monkeypatch):
    handler, cap = _plain_handler("/kodi/magma/magma-no-existe.m3u8", _resolver(monkeypatch=monkeypatch))
    handler._handle_request()
    assert cap.status == 404

    handler, cap = _plain_handler("/kodi/magma/bad:slug.m3u8", _resolver(monkeypatch=monkeypatch))
    handler._handle_request()
    assert cap.status == 400

    broken = _resolver(RecordingPool([_response(404, b"")]), monkeypatch=monkeypatch)
    handler, cap = _plain_handler(f"/kodi/magma/{LOGO_SLUG}.m3u8", broken)
    handler._handle_request()
    assert cap.status == 503


def test_get_magma_resolver_is_lazy_cached(monkeypatch):
    http_server = _m("resources.lib.http_server")
    magma_module = _m("resources.lib.magma_resolver")
    previous = http_server.FlowProxyHandler.magma_resolver
    monkeypatch.setattr(magma_module, "get_addon_setting", lambda key, default="": default)
    monkeypatch.setattr(http_server.FlowProxyHandler, "magma_resolver", None)
    try:
        first = http_server.FlowProxyHandler.get_magma_resolver()
        assert isinstance(first, magma_module.MagmaResolver)
        assert http_server.FlowProxyHandler.get_magma_resolver() is first
    finally:
        monkeypatch.setattr(http_server.FlowProxyHandler, "magma_resolver", previous)


# ── Logos: semáforo, dedup, ETag y modo local ──────────────────────────────

def _prepare_logo_env(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    profile = tmp_path / "profile"
    monkeypatch.setattr(http_server, "get_addon_profile_dir", lambda: profile)
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: profile)
    monkeypatch.setattr(http_server, "_logo_negative_cache", OrderedDict())
    monkeypatch.setattr(http_server, "_logo_meta_cache", OrderedDict())
    http_server._clear_m3u_cache()
    return profile


def test_logo_dedup_sha256_etag_and_304(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    profile = _prepare_logo_env(monkeypatch, tmp_path)
    downloads = []

    class LogoPool:
        def request(self, method, url, headers=None, timeout=None, max_bytes=None,
                    follow_redirects=False, body=None):
            downloads.append((url, max_bytes, timeout, follow_redirects))
            return _response(200, PNG_BYTES)

    monkeypatch.setattr(http_server, "_get_logo_http_pool", lambda: LogoPool())
    flow = SimpleNamespace(
        _slug_mappings={
            LOGO_SLUG: {"tvg_logo": LOGO_URL},
            "magma-bob": {"tvg_logo": LOGO_URL},
        },
        local_logos_only=False,
    )
    handler, cap = _plain_handler(f"/logo/{LOGO_SLUG}", None, flow=flow)
    handler._serve_logo(LOGO_SLUG, flow)
    assert cap.status == 200
    assert cap.body.getvalue() == PNG_BYTES
    etag = cap.headers["ETag"]
    assert etag
    expected = profile / "logos" / f"{hashlib.sha256(LOGO_URL.encode()).hexdigest()}.img"
    assert expected.is_file()

    handler2, cap2 = _plain_handler("/logo/magma-bob", None, flow=flow)
    handler2._serve_logo("magma-bob", flow)
    assert cap2.status == 200
    assert len(downloads) == 1  # dos slugs, mismo logo_url => una descarga

    handler3, cap3 = _plain_handler(
        f"/logo/{LOGO_SLUG}", None, flow=flow, headers={"Host": "x", "If-None-Match": etag}
    )
    handler3._serve_logo(LOGO_SLUG, flow)
    assert cap3.status == 304
    assert cap3.body.getvalue() == b""


def test_logo_remote_downloads_bounded_by_semaphore(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    _prepare_logo_env(monkeypatch, tmp_path)
    active, peak = [0], [0]
    guard = threading.Lock()
    entered, release = threading.Event(), threading.Event()
    slugs = [f"magma-u8-{i}" for i in range(5)]

    class SlowPool:
        def request(self, method, url, headers=None, timeout=None, max_bytes=None,
                    follow_redirects=False, body=None):
            with guard:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            entered.set()
            assert release.wait(timeout=4.0)
            with guard:
                active[0] -= 1
            return _response(200, PNG_BYTES)

    monkeypatch.setattr(http_server, "_get_logo_http_pool", lambda: SlowPool())
    flow = SimpleNamespace(
        _slug_mappings={s: {"tvg_logo": f"https://i.tvcluboficial.invalid/{s}.png"} for s in slugs},
        local_logos_only=False,
    )
    statuses = []

    def _worker(slug):
        h, cap = _plain_handler(f"/logo/{slug}", None, flow=flow)
        h._serve_logo(slug, flow)
        statuses.append(cap.status)

    threads = [threading.Thread(target=_worker, args=(s,), daemon=True) for s in slugs]
    for thread in threads:
        thread.start()
    assert entered.wait(timeout=4.0)
    release.set()
    for thread in threads:
        thread.join(timeout=4.0)
    assert 1 <= peak[0] <= http_server._LOGO_REMOTE_MAX_CONCURRENT
    assert all(status in (200, 503, 404) for status in statuses)


def test_logo_oversized_remote_body_is_rejected(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    profile = _prepare_logo_env(monkeypatch, tmp_path)
    big = PNG_BYTES + b"x" * http_server._LOGO_MAX_BYTES
    seen = []

    class BigPool:
        def request(self, *args, **kwargs):
            seen.append(kwargs.get("max_bytes"))
            return _response(200, big)

    monkeypatch.setattr(http_server, "_get_logo_http_pool", lambda: BigPool())
    flow = SimpleNamespace(_slug_mappings={LOGO_SLUG: {"tvg_logo": LOGO_URL}}, local_logos_only=False)
    handler, cap = _plain_handler(f"/logo/{LOGO_SLUG}", None, flow=flow)
    handler._serve_logo(LOGO_SLUG, flow)
    assert cap.status == 404
    assert seen and seen[0] <= http_server._LOGO_MAX_BYTES + 1
    assert list((profile / "logos").glob("*.img")) == []


def test_local_logos_only_never_downloads(monkeypatch, tmp_path):
    http_server = _m("resources.lib.http_server")
    _prepare_logo_env(monkeypatch, tmp_path)

    class NoNetPool:
        def request(self, *args, **kwargs):
            raise AssertionError("local_logos_only no debe usar red")

    monkeypatch.setattr(http_server, "_get_logo_http_pool", lambda: NoNetPool())
    flow = SimpleNamespace(
        _slug_mappings={LOGO_SLUG: {"tvg_logo": LOGO_URL}},
        local_logos_only=True,
    )
    handler, cap = _plain_handler(f"/logo/{LOGO_SLUG}", None, flow=flow)
    handler._serve_logo(LOGO_SLUG, flow)
    assert cap.status == 404


def test_sync_reloads_magma_and_clears_url_cache(monkeypatch):
    http_server = _m("resources.lib.http_server")
    resolver = _resolver(monkeypatch=monkeypatch)
    resolver.resolve_stream(LOGO_SLUG)
    assert resolver._url_cache
    vault = SimpleNamespace(load=lambda force=False: 1, _version=1)
    epg = SimpleNamespace(_schedule_epg_refresh=lambda force=False: True)
    monkeypatch.setattr(http_server, "get_default_vault", lambda: vault)
    monkeypatch.setattr(http_server, "get_epg_provider", lambda: epg)
    monkeypatch.setattr(http_server, "disney_active", lambda force=False: False)
    flow = SimpleNamespace(
        _slug_mappings={}, _channel_cache={"stale": 1},
        refresh_settings=lambda: None, load_mappings=lambda: None,
    )
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path, handler.command = "/sync", "POST"
    handler.headers = {"Host": "127.0.0.1:18080"}
    handler.rfile = BytesIO(b"")
    handler.wfile = BytesIO()
    cap = SimpleNamespace(status=None)
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda *a, **k: None
    handler.end_headers = lambda: None
    handler._write_body = lambda data: True
    handler.magma_resolver = resolver
    handler._handle_sync(flow)
    assert cap.status == 200
    assert resolver._url_cache == {}
    assert flow._channel_cache == {}
