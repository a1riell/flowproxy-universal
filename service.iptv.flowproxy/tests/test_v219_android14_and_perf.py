"""Tests v2.1.9 — Android 14 / TLS / SSRF / caché M3U / EPG / DGO / wake."""

from __future__ import annotations

import gzip
import inspect
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
from types import SimpleNamespace
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import pytest

ADDON_DIR = Path(__file__).resolve().parent.parent
if str(ADDON_DIR) not in sys.path:
    sys.path.insert(0, str(ADDON_DIR))

from resources.lib import custom_m3u, device_profile, dgo_resolver, flow_epg, http_server, utils
from resources.lib.disney import session as disney_session
import service


# ── Helpers ────────────────────────────────────────────────────────────────


class _FakeResponse:
    def __init__(self, body: bytes, headers=None, on_first_read=None):
        self._body = body
        self._offset = 0
        self.headers = headers or {}
        self._on_first_read = on_first_read
        self._reads = 0
        self.closed = False

    def read(self, amount=-1):
        self._reads += 1
        if self._reads == 1 and callable(self._on_first_read):
            self._on_first_read()
        if amount is None or amount < 0:
            out, self._offset = self._body[self._offset:], len(self._body)
            return out
        out = self._body[self._offset:self._offset + amount]
        self._offset += len(out)
        return out

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


# ── 1. utils.create_verified_ssl_context() ────────────────────────────────


def test_verified_ssl_context_loads_android_apex_cacerts_with_fallback(monkeypatch):
    utils_mod = utils
    monkeypatch.setattr(utils_mod, "_VERIFIED_SSL_CTX", None)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    class _FakeContext:
        def __init__(self):
            self.loaded = []
            self.ca_count = 0

        def cert_store_stats(self):
            return {"x509_ca": self.ca_count}

        def load_verify_locations(self, **kwargs):
            self.loaded.append(kwargs)
            if kwargs.get("capath") == "/apex/com.android.conscrypt/cacerts":
                raise OSError("apex no accesible")
            if kwargs.get("capath") == "/system/etc/security/cacerts":
                self.ca_count = 3
            if kwargs.get("cafile") == "/etc/ssl/certs/ca-certificates.crt":
                self.ca_count = 1

    created = _FakeContext()
    monkeypatch.setattr(utils_mod.ssl, "create_default_context", lambda: created)

    ctx = utils_mod.create_verified_ssl_context()
    assert ctx is created
    capaths = [call.get("capath") for call in created.loaded if "capath" in call]
    assert capaths[0] == "/apex/com.android.conscrypt/cacerts"
    assert "/system/etc/security/cacerts" in capaths
    assert created.ca_count > 0


def test_verified_ssl_context_skips_android_fallbacks_when_store_has_ca(monkeypatch):
    utils_mod = utils
    monkeypatch.setattr(utils_mod, "_VERIFIED_SSL_CTX", None)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    class _FakeContext:
        def __init__(self):
            self.loaded = []

        def cert_store_stats(self):
            return {"x509_ca": 140}

        def load_verify_locations(self, **kwargs):
            self.loaded.append(kwargs)

    created = _FakeContext()
    monkeypatch.setattr(utils_mod.ssl, "create_default_context", lambda: created)
    assert utils_mod.create_verified_ssl_context() is created
    assert created.loaded == []


# ── 2. HttpKeepAlivePool redirect header stripping ────────────────────────


def test_keepalive_pool_strips_sensitive_headers_on_cross_host_redirect(monkeypatch):
    calls = []
    responses = [
        utils.HttpResponse(
            status=302,
            headers={"Location": "https://other.example/next"},
            body=b"",
        ),
        utils.HttpResponse(status=200, headers={}, body=b"ok"),
    ]

    def _fake_send_once(
        self, method, url, headers, timeout, max_bytes, drain_body,
        body=None, retry_reused=True,
    ):
        calls.append((method, url, dict(headers or {})))
        return responses.pop(0)

    monkeypatch.setattr(utils.HttpKeepAlivePool, "_send_once", _fake_send_once)
    pool = utils.HttpKeepAlivePool(max_hosts=1, max_per_host=1)
    resp = pool.request(
        "GET",
        "https://first.example/start",
        headers={
            "Authorization": "Bearer secreto",
            "cookie": "sid=1",
            "PROXY-AUTHORIZATION": "Basic abc",
            "X-Keep": "yes",
        },
        follow_redirects=True,
    )
    assert resp.status == 200
    assert resp.final_url == "https://other.example/next"
    assert len(calls) == 2
    first_headers = {k.lower(): v for k, v in calls[0][2].items()}
    assert first_headers["authorization"] == "Bearer secreto"
    assert first_headers["cookie"] == "sid=1"
    assert first_headers["proxy-authorization"] == "Basic abc"
    second_headers = {k.lower(): v for k, v in calls[1][2].items()}
    assert "authorization" not in second_headers
    assert "cookie" not in second_headers
    assert "proxy-authorization" not in second_headers
    assert second_headers.get("x-keep") == "yes"


# ── 3. Disney session urlopen context ─────────────────────────────────────


def test_disney_session_urlopen_calls_pass_explicit_verified_context(monkeypatch, tmp_path):
    sentinel = object()
    sentinel2 = object()
    contexts = []

    def _make_urlopen(ctx_holder):
        def _urlopen(request, timeout=None, context=None):
            contexts.append(context)
            ctx_holder.append(context)
            body = json.dumps({"access_token": "token-1"}).encode("utf-8")
            return _FakeResponse(body)

        return _urlopen

    ctx_remote = []
    monkeypatch.setattr(disney_session, "create_verified_ssl_context", lambda: sentinel)
    monkeypatch.setattr(disney_session.urllib.request, "urlopen", _make_urlopen(ctx_remote))
    manager = disney_session.DisneySessionManager(
        role=disney_session.SESSION_ROLE_SNAPSHOT_READER,
        session_source="https://snapshot.example/session.json",
        target_dir=tmp_path,
    )
    manager._maybe_fetch_remote_snapshot()
    assert ctx_remote == [sentinel]

    ctx_import = []
    monkeypatch.setattr(disney_session, "create_verified_ssl_context", lambda: sentinel2)
    monkeypatch.setattr(disney_session.urllib.request, "urlopen", _make_urlopen(ctx_import))
    result = disney_session.import_session_from_source(
        "https://snapshot.example/session.json", target_dir=tmp_path / "imported"
    )
    assert result["access_token"] == "token-1"
    assert ctx_import == [sentinel2]


# ── 4. device_profile.classify_hardware Android 14 4K ─────────────────────


def _detect_hw_with(monkeypatch, *, total, avail, cma, arch, bits, platform="android"):
    monkeypatch.setattr(device_profile, "_platform_name", lambda: platform)
    monkeypatch.setattr(device_profile, "_arch", lambda _bits: arch)
    monkeypatch.setattr(device_profile, "parse_proc_meminfo", lambda _text: (total, avail, cma))
    monkeypatch.setattr(device_profile, "_soc_hint", lambda: "Amlogic")
    monkeypatch.setattr(device_profile, "detect_embedded_linux", lambda: False)
    monkeypatch.setattr(device_profile.struct, "calcsize", lambda _fmt: bits // 8)
    monkeypatch.setattr(device_profile.Path, "read_text", lambda self, *a, **k: "MemTotal: 1 kB\n")
    return device_profile.detect_hardware()


@pytest.mark.parametrize(
    "total,arch,bits",
    [
        (2048, "armv7", 32),
        (3072, "armv7", 32),
        (2048, "armv8", 64),
        (4096, "armv8", 64),
    ],
)
def test_android14_tvbox_4k_with_low_cma_is_balanced_and_not_spoofed(
    monkeypatch, total, arch, bits
):
    hw = _detect_hw_with(
        monkeypatch, total=total, avail=600, cma=128, arch=arch, bits=bits
    )
    assert hw.spoofed_ram is False
    assert device_profile.classify_hardware(hw) == "balanced"
    assert device_profile.classify_hardware(hw) != "light"


def test_android14_stick_2_981_mib_remains_light(monkeypatch):
    hw = _detect_hw_with(
        monkeypatch, total=981, avail=420, cma=128, arch="armv7", bits=32
    )
    assert device_profile.classify_hardware(hw) == "light"
    assert device_profile.get_device_profile(mode_override="auto", hw=hw).tier == "light"


# ── 5. custom_m3u ─────────────────────────────────────────────────────────


def test_custom_m3u_rejects_gzip_bomb_beyond_max_bytes(monkeypatch, tmp_path):
    bomb = gzip.compress(b"A" * 200_000)
    with pytest.raises(ValueError, match="custom_m3u_too_large"):
        custom_m3u._decompress_gzip_bounded(bomb, 1024)

    monkeypatch.setattr(
        custom_m3u.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeResponse(bomb, headers={"Content-Encoding": "gzip"}),
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path, max_bytes=1024)
    with pytest.raises(ValueError, match="custom_m3u_too_large"):
        manager._fetch_text("https://example.invalid/bomb.m3u")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/playlist.m3u",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/list.m3u",
    ],
)
def test_custom_m3u_blocks_ssrf_initial_url(monkeypatch, tmp_path, url):
    monkeypatch.setattr(
        custom_m3u.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("SSRF: no debe abrir la URL bloqueada"),
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    with pytest.raises(ValueError, match="custom_m3u_url_blocked"):
        manager._fetch_text(url)


@pytest.mark.parametrize(
    "location",
    [
        "http://127.0.0.1/playlist.m3u",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/list.m3u",
    ],
)
def test_custom_m3u_blocks_ssrf_redirect_location(location):
    handler = custom_m3u._SafeRedirectHandler()
    req = urllib.request.Request("https://public.example/start.m3u")
    with pytest.raises(ValueError, match="custom_m3u_url_blocked"):
        handler.redirect_request(req, None, 302, "Found", {}, location)


def test_custom_m3u_memory_cache_does_not_reparse_unchanged_file(monkeypatch, tmp_path):
    path = tmp_path / "custom_m3u_1.m3u"
    path.write_text(
        '#EXTINF:-1 tvg-id="a" tvg-logo="http://logo/1.png",Canal Uno\n'
        "https://example.invalid/1.m3u8\n",
        encoding="utf-8",
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)

    lines1, sha1, count1 = manager._read_slot_lines_cached(1, False, "Grupo")
    assert count1 == 1
    assert 'tvg-logo="http://logo/1.png"' in lines1[0]

    reads = []
    original_read_text = custom_m3u.Path.read_text

    def _counting_read_text(self, *args, **kwargs):
        if self == path:
            reads.append(1)
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(custom_m3u.Path, "read_text", _counting_read_text)

    # Mismo (mtime_ns, size, local_logos_only, group_name) -> cache RAM.
    lines2, sha2, count2 = manager._read_slot_lines_cached(1, False, "Grupo")
    assert lines2 == lines1 and sha2 == sha1 and count2 == count1
    assert len(reads) == 0

    # Cambios de flags/grupo forman parte de la clave y sí releen.
    lines_logos, _, _ = manager._read_slot_lines_cached(1, True, "Grupo")
    assert 'tvg-logo=' not in lines_logos[0]
    assert len(reads) == 1
    manager._read_slot_lines_cached(1, False, "Otro")
    assert len(reads) == 2

    # Cambio de tamaño/mtime invalida la entrada.
    path.write_text(
        '#EXTINF:-1 tvg-id="a" tvg-logo="http://logo/1.png",Canal Uno\n'
        "https://example.invalid/1.m3u8\n"
        '#EXTINF:-1 tvg-id="b" tvg-logo="http://logo/2.png",Canal Dos\n'
        "https://example.invalid/2.m3u8\n",
        encoding="utf-8",
    )
    os.utime(path, ns=(time.time_ns() + 1_000_000, time.time_ns() + 1_000_000))
    _, _, count3 = manager._read_slot_lines_cached(1, False, "Grupo")
    assert count3 == 2
    assert len(reads) >= 3


def test_custom_m3u_slot_chno_offsets_9000_and_10000(monkeypatch, tmp_path):
    payload = (
        "#EXTM3U\n"
        '#EXTINF:-1 tvg-id="a" tvg-name="Uno",Uno\n'
        "https://example.invalid/uno.m3u8\n"
        '#EXTINF:-1 tvg-id="b" tvg-name="Dos",Dos\n'
        "https://example.invalid/dos.m3u8\n"
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    monkeypatch.setattr(
        manager, "_fetch_text", lambda url, stop_event=None: payload
    )

    assert manager._download_slot(1, "https://example.invalid/1.m3u", "EXTERNA 1") == 2
    slot1 = (tmp_path / "custom_m3u_1.m3u").read_text(encoding="utf-8").splitlines()
    assert 'tvg-chno="9000"' in slot1[0]
    assert 'tvg-chno="9001"' in slot1[2]

    assert manager._download_slot(2, "https://example.invalid/2.m3u", "EXTERNA 2") == 2
    slot2 = (tmp_path / "custom_m3u_2.m3u").read_text(encoding="utf-8").splitlines()
    assert 'tvg-chno="10000"' in slot2[0]
    assert 'tvg-chno="10001"' in slot2[2]


def test_custom_m3u_on_slot_updated_fires_outside_lock_on_0_to_n(monkeypatch, tmp_path):
    observed = {}
    lock_probe = {}

    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)

    def _callback(slot, count, prev_count):
        observed["args"] = (slot, count, prev_count)

        def _probe():
            acquired = manager._lock.acquire(timeout=1.0)
            lock_probe["acquired"] = bool(acquired)
            if acquired:
                manager._lock.release()

        thread = threading.Thread(target=_probe, daemon=True)
        thread.start()
        thread.join(timeout=2.0)
        lock_probe["joined"] = not thread.is_alive()

    manager.set_on_slot_updated(_callback)
    monkeypatch.setattr(
        manager, "_download_slot", lambda slot, url, group, stop_event=None: 4
    )
    manager._worker_slot(1, "https://example.invalid/list.m3u", "EXTERNA 1")
    assert observed.get("args") == (1, 4, 0)
    assert lock_probe.get("joined") is True
    assert lock_probe.get("acquired") is True


def test_custom_m3u_stop_and_stop_event_abort_download_cleanly(monkeypatch, tmp_path):
    monkeypatch.setattr(
        custom_m3u.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("detenido: no debe iniciar descarga"),
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    manager.stop()
    with pytest.raises(ValueError, match="custom_m3u_stopped"):
        manager._fetch_text("https://example.invalid/list.m3u")

    stop_event = threading.Event()
    stop_event.set()
    manager2 = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    with pytest.raises(ValueError, match="custom_m3u_stopped"):
        manager2._fetch_text("https://example.invalid/list.m3u", stop_event=stop_event)

    # Evento activado durante la lectura del cuerpo: aborta en el siguiente chequeo.
    ev = threading.Event()
    response = _FakeResponse(b"x" * 1024, on_first_read=ev.set)
    monkeypatch.setattr(
        custom_m3u.urllib.request, "urlopen", lambda *a, **k: response
    )
    with pytest.raises(ValueError, match="custom_m3u_stopped"):
        manager2._fetch_text("https://example.invalid/list.m3u", stop_event=ev)
    assert response.closed is True

    # El worker trata el aborto como parada limpia, sin registrar error.
    manager3 = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    monkeypatch.setattr(
        manager3,
        "_download_slot",
        lambda *a, **k: (_ for _ in ()).throw(ValueError("custom_m3u_stopped")),
    )
    manager3._worker_slot(1, "https://example.invalid/list.m3u", "EXTERNA 1")
    assert manager3._last_error == {}
    assert 1 not in manager3._inflight


# ── 6. flow_epg y callback primer EPG ─────────────────────────────────────


@pytest.mark.parametrize("kind", ["http_error", "dns_urlerror"])
def test_flow_epg_http_and_dns_errors_do_not_retry_with_insecure_context(
    monkeypatch, tmp_path, kind
):
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: tmp_path)
    verified_ctx = object()
    monkeypatch.setattr(flow_epg, "create_verified_ssl_context", lambda: verified_ctx)
    insecure_calls = []
    monkeypatch.setattr(
        flow_epg,
        "create_insecure_ssl_context",
        lambda: insecure_calls.append(1) or object(),
    )
    urlopen_calls = []

    def _urlopen(req, timeout=None, context=None):
        urlopen_calls.append(context)
        if kind == "http_error":
            raise urllib.error.HTTPError(
                req.full_url, 404, "Not Found", {}, None
            )
        raise urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))

    monkeypatch.setattr(flow_epg.urllib.request, "urlopen", _urlopen)
    provider = flow_epg.FlowEPGProvider()
    provider.epg_source = "https://epg.example.invalid/guide.xml"
    assert provider._download_epg_fallback(force=True) is None
    assert urlopen_calls == [verified_ctx]
    assert insecure_calls == []


def test_flow_epg_cooldown_early_return_skips_gc_collect(monkeypatch, tmp_path):
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(flow_epg, "create_verified_ssl_context", lambda: object())
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("en cooldown no debe haber red"),
    )
    gc_calls = []
    monkeypatch.setattr(flow_epg.gc, "collect", lambda: gc_calls.append(1))
    provider = flow_epg.FlowEPGProvider()
    provider.epg_source = "https://epg.example.invalid/guide.xml"
    provider._last_download_attempt = time.monotonic()
    assert provider._download_epg_fallback(force=False) is None
    assert gc_calls == []


def test_service_first_epg_callback_schedules_retry_when_reload_fails(monkeypatch):
    monkeypatch.setattr(service, "_stop_event", threading.Event())
    monkeypatch.setattr(service, "_current_httpd", None)
    monkeypatch.setattr(service, "is_player_active", lambda: False)
    monkeypatch.setattr(service, "should_wait_for_selector", lambda: False)
    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kwargs: False)
    scheduled = []
    monkeypatch.setattr(
        service, "_schedule_first_epg_retries", lambda: scheduled.append(1)
    )
    result = service._on_first_epg_ready()
    assert result is False
    assert scheduled == [1]

    monkeypatch.setattr(service, "reload_iptv_simple", lambda **kwargs: True)
    assert service._on_first_epg_ready() is True
    assert scheduled == [1]


# ── 7. dgo_resolver anchor ────────────────────────────────────────────────


_KID = "00112233445566778899aabbccddeeff"


def _dgo_mpd(
    *,
    include_start: bool = True,
    start: str = "100.000",
    pto: str = "100000",
    period_id: str = "period-old",
    as_id: str = "as-old",
    start_number: str = "10",
    segment_t: str = "200000",
    kid: str = _KID,
    rep_id: str = "video-1",
    media: str = "seg-$Time$.m4s",
) -> ET.Element:
    start_attr = f' start="PT{start}S"' if include_start else ""
    return ET.fromstring(
        (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" '
            'availabilityStartTime="2026-12-15T00:00:00Z" publishTime="2026-12-15T01:00:00Z">'
            f'<Period id="{period_id}"{start_attr}>'
            f'<AdaptationSet id="{as_id}" contentType="video" mimeType="video/mp4" codecs="avc1">'
            f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" default_KID="{kid}"/>'
            f'<SegmentTemplate timescale="1000" initialization="init.mp4" media="{media}" '
            f'startNumber="{start_number}" presentationTimeOffset="{pto}" availabilityTimeOffset="1.5">'
            f'<SegmentTimeline><S t="{segment_t}" d="2000" r="2"/></SegmentTimeline>'
            "</SegmentTemplate>"
            f'<Representation id="{rep_id}" bandwidth="1000000" width="1280" height="720"/>'
            "</AdaptationSet>"
            "</Period>"
            "</MPD>"
        ).encode("utf-8")
    )


def test_dgo_live_anchor_without_start_assumes_zero():
    resolver = dgo_resolver.DgoResolver(channels_path=Path("/nonexistent/channels.json"))
    try:
        root = _dgo_mpd(include_start=False)
        period = next(
            c for c in list(root) if dgo_resolver._local(c.tag) == "Period"
        )
        built = resolver._build_live_period_anchor(period)
        assert built is not None
        snapshot, _elements = built
        assert snapshot["start"] == 0.0
        assert snapshot["period_start_str"] == "PT0.000S"

        resolver._apply_live_period_anchor("slug-sin-start", root)
        stored = resolver._coalesce_anchors["slug-sin-start"]
        assert stored["start"] == 0.0
        assert stored["period_start_str"] == "PT0.000S"

        # Un MPD posterior con drift leve se reescribe contra el ancla PT0.000S.
        rotated = _dgo_mpd(
            start="0.010",
            pto="100000",
            period_id="period-new",
            as_id="as-new",
        )
        resolver._apply_live_period_anchor("slug-sin-start", rotated)
        rotated_period = next(
            c for c in list(rotated) if dgo_resolver._local(c.tag) == "Period"
        )
        assert rotated_period.attrib["id"] == "period-old"
        assert rotated_period.attrib["start"] == "PT0.000S"
    finally:
        resolver.close()


def test_dgo_anchor_over_24h_reanchors_live_period():
    resolver = dgo_resolver.DgoResolver(channels_path=Path("/nonexistent/channels.json"))
    try:
        assert resolver.ANCHOR_MAX_AGE_SECONDS == 86400.0
        resolver._apply_live_period_anchor("slug", _dgo_mpd(start="100.000"))
        assert resolver._coalesce_anchors["slug"]["start"] == pytest.approx(100.0)

        expired_start = 100.0 + resolver.ANCHOR_MAX_AGE_SECONDS + 1.0
        expired = _dgo_mpd(
            start=f"{expired_start:.3f}",
            pto="100000",
            period_id="period-expired",
            as_id="as-expired",
        )
        resolver._apply_live_period_anchor("slug", expired)
        period = next(
            c for c in list(expired) if dgo_resolver._local(c.tag) == "Period"
        )
        assert period.attrib["id"] == "period-expired"
        assert period.attrib["start"] == f"PT{expired_start:.3f}S"
        assert resolver._coalesce_anchors["slug"]["start"] == pytest.approx(expired_start)
    finally:
        resolver.close()


# ── 8. service.py wake detection y perfil caché M3U ────────────────────────


def test_wake_invalidation_clears_caches_and_closes_pools(monkeypatch):
    calls = []

    class _FakeResolver:
        def clear_caches(self):
            calls.append("flow_clear")

    class _FakeDgo:
        def clear_caches(self):
            calls.append("dgo_clear")

    monkeypatch.setattr(service, "close_http_pools", lambda: calls.append("close_pools"))
    monkeypatch.setattr(service, "_clear_m3u_cache", lambda: calls.append("clear_m3u"))
    monkeypatch.setattr(service.FlowProxyHandler, "resolver", _FakeResolver())
    monkeypatch.setattr(service.FlowProxyHandler, "dgo_resolver", _FakeDgo())

    now_mono = 1234.5
    assert service._invalidate_caches_after_suspend(now_mono) == now_mono
    assert "close_pools" in calls
    assert "flow_clear" in calls
    assert "dgo_clear" in calls
    assert "clear_m3u" in calls


def test_service_main_detects_wake_wall_minus_mono_gt_60s():
    source = inspect.getsource(service.main)
    assert "(now_wall - last_wall) - (now_mono - last_mono) > 60.0" in source
    assert "_invalidate_caches_after_suspend(now_mono)" in source


def test_m3u_cache_max_entries_light_2_and_high_8(monkeypatch):
    monkeypatch.setattr(
        device_profile,
        "get_device_profile",
        lambda *a, **k: SimpleNamespace(tier="light"),
    )
    assert http_server._m3u_cache_max_entries() == 2

    monkeypatch.setattr(
        device_profile,
        "get_device_profile",
        lambda *a, **k: SimpleNamespace(tier="high"),
    )
    assert http_server._m3u_cache_max_entries() == 8
