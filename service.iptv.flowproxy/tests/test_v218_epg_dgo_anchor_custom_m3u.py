"""Tests v2.1.8 — Bloque A: EPG primer arranque, ancla DGO y M3U externa opt-in."""

from __future__ import annotations

from collections import OrderedDict
from io import BytesIO
import json
from pathlib import Path
import re
import sys
import threading
import time
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest

ADDON_DIR = Path(__file__).resolve().parent.parent
if str(ADDON_DIR) not in sys.path:
    sys.path.insert(0, str(ADDON_DIR))

from resources.lib import custom_m3u, dgo_resolver, flow_epg, http_server


# ── Helpers ────────────────────────────────────────────────────────────────


class _FakeHttpResponse:
    def __init__(self, body: bytes, headers=None, chunked: bool = True):
        self._body = body
        self._offset = 0
        self.headers = headers or {}
        self._chunked = chunked
        self.closed = False

    def read(self, amount=-1):
        if not self._chunked or amount is None or amount < 0:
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


def _xmltv(min_bytes: int = 60_000) -> bytes:
    head = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<tv generator-info-name="flowproxy-test">\n'
        b'  <channel id="ch1"><display-name>Canal 1</display-name></channel>\n'
    )
    prog = (
        b'  <programme start="20261128000000 +0000" stop="20261128010000 +0000" '
        b'channel="ch1"><title lang="es">Programa</title></programme>\n'
    )
    repeats = max(1, (min_bytes - len(head) - len(b"</tv>\n")) // len(prog) + 1)
    return head + prog * repeats + b"</tv>\n"


def _make_handler(path: str, *, headers=None, resolver=None, server=None):
    cap = SimpleNamespace(status=None, headers={}, header_list=[], body=BytesIO(), writes=[])
    h = object.__new__(http_server.FlowProxyHandler)
    h.path = path
    h.command = "GET"
    h.headers = dict(headers or {"Host": "127.0.0.1:18080"})
    h.server = server or SimpleNamespace(server_port=18080, server_address=("127.0.0.1", 18080))
    h.wfile = cap.body
    h.close_connection = False
    h.send_response = lambda code, *a, **k: setattr(cap, "status", int(code))

    def _send_hdr(key, value):
        cap.headers[key] = value
        cap.header_list.append((key, value))

    h.send_header = _send_hdr
    h.end_headers = lambda: None
    h._write_body = lambda data: (cap.writes.append(len(data)), cap.body.write(data))[1] or True
    h.resolver = resolver
    h.magma_resolver = None
    return h, cap


# ── A1: EPG sintético no cacheable + callback de primer EPG ────────────────


def test_a1_send_epg_headers_synthetic_no_store_and_disk_cacheable():
    h, cap = _make_handler("/epg.xml")
    h._send_epg_headers(False, '"syn"', time.time(), None, cacheable=False)
    assert cap.status == 200
    assert cap.headers["Cache-Control"] == "no-store, no-cache, must-revalidate"

    h2, cap2 = _make_handler("/epg.xml")
    h2._send_epg_headers(False, '"disk"', time.time(), 1234, cacheable=True)
    assert cap2.headers["Cache-Control"] == "public, max-age=3600"


def test_a1_serve_epg_synthetic_payload_and_304_are_not_publicly_cacheable(monkeypatch):
    fake_provider = SimpleNamespace(
        get_epg_stream=lambda compressed=False, stop_event=None, background_sanitize=False: (
            None,
            b"<tv><channel id=\"syn\"/></tv>",
            '"syn-1"',
            time.time(),
            False,
        )
    )
    monkeypatch.setattr(http_server, "get_epg_provider", lambda: fake_provider)

    h, cap = _make_handler("/epg.xml")
    h._disney_epg_fragment = lambda: (None, "")
    h._serve_epg("/epg.xml")
    assert cap.status == 200
    assert cap.headers["Cache-Control"] == "no-store, no-cache, must-revalidate"
    assert b"<tv>" in cap.body.getvalue()

    h2, cap2 = _make_handler("/epg.xml", headers={"If-None-Match": '"syn-1"'})
    h2._disney_epg_fragment = lambda: (None, "")
    h2._serve_epg("/epg.xml")
    assert cap2.status == 200
    assert cap2.headers["Cache-Control"] == "no-store, no-cache, must-revalidate"


def _epg_provider(monkeypatch, tmp_path, callback):
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(flow_epg.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    (tmp_path / "home").mkdir(exist_ok=True)
    provider = flow_epg.FlowEPGProvider(on_first_epg_ready=callback)
    provider.epg_source = "https://epg.example.invalid/guide.xml"
    return provider


def test_a1_first_clean_download_fires_callback_exactly_once(monkeypatch, tmp_path):
    calls = []
    provider = _epg_provider(monkeypatch, tmp_path, lambda: calls.append("first"))
    body = _xmltv()
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeHttpResponse(body, headers={"Content-Encoding": ""}),
    )

    assert provider._download_epg_fallback(force=True, min_bytes=200) == tmp_path / "epg.xml"
    assert calls == ["first"]
    assert (tmp_path / "epg.xml").is_file()
    assert (tmp_path / "epg.xml.gz").is_file()

    # Segunda descarga: ya existía un EPG válido y además rige la guarda one-shot.
    assert provider._download_epg_fallback(force=True, min_bytes=200) == tmp_path / "epg.xml"
    assert calls == ["first"]


def test_a1_existing_valid_epg_does_not_fire_first_callback(monkeypatch, tmp_path):
    (tmp_path / "epg.xml").write_bytes(_xmltv(400))
    calls = []
    provider = _epg_provider(monkeypatch, tmp_path, lambda: calls.append("first"))
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeHttpResponse(_xmltv(), headers={}),
    )
    assert provider._download_epg_fallback(force=True, min_bytes=200) == tmp_path / "epg.xml"
    assert calls == []


# ── A2: ancla de Period live DGO ───────────────────────────────────────────


_KID = "00112233445566778899aabbccddeeff"


def _dgo_mpd(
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
    return ET.fromstring(
        (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" '
            'availabilityStartTime="2026-12-15T00:00:00Z" publishTime="2026-12-15T01:00:00Z">'
            f'<Period id="{period_id}" start="PT{start}S">'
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


def _dgo_resolver(tmp_path):
    return dgo_resolver.DgoResolver(
        profile_dir=tmp_path,
        channels_path=tmp_path / "channels.json",
    )


def _period(root: ET.Element) -> ET.Element:
    return next(c for c in list(root) if dgo_resolver._local(c.tag) == "Period")


def _adaptation(root: ET.Element) -> ET.Element:
    return next(c for c in _period(root) if dgo_resolver._local(c.tag) == "AdaptationSet")


def _template(root: ET.Element) -> ET.Element:
    return next(c for c in _adaptation(root) if dgo_resolver._local(c.tag) == "SegmentTemplate")


def test_a2_anchor_survives_period_rotation_within_50ms(tmp_path):
    resolver = _dgo_resolver(tmp_path)
    try:
        first = _dgo_mpd()
        resolver._apply_live_period_anchor("tyc-sports", first)
        assert len(resolver._coalesce_anchors) == 1

        rotated = _dgo_mpd(
            start="100.040",
            pto="100000",
            period_id="period-new",
            as_id="as-new",
            start_number="20",
            segment_t="204000",
        )
        resolver._apply_live_period_anchor("tyc-sports", rotated)
        period = _period(rotated)
        adaptation = _adaptation(rotated)
        template = _template(rotated)
        assert period.attrib["id"] == "period-old"
        assert period.attrib["start"] == "PT100.000S"
        assert adaptation.attrib["id"] == "as-old"
        assert template.attrib["presentationTimeOffset"] == "100000"
        # Se preservan startNumber y el <S t="..."> actuales.
        assert template.attrib["startNumber"] == "20"
        seg = next(c for c in template if dgo_resolver._local(c.tag) == "SegmentTimeline")
        first_s = next(c for c in seg if dgo_resolver._local(c.tag) == "S")
        assert first_s.attrib["t"] == "204000"
    finally:
        resolver.close()


def test_a2_drift_over_50ms_or_changed_signature_reanchors(tmp_path):
    resolver = _dgo_resolver(tmp_path)
    try:
        resolver._apply_live_period_anchor("slug", _dgo_mpd())
        drifted = _dgo_mpd(start="103.000", pto="102000", period_id="period-drift", as_id="as-drift")
        resolver._apply_live_period_anchor("slug", drifted)
        assert _period(drifted).attrib["id"] == "period-drift"
        assert _period(drifted).attrib["start"] == "PT103.000S"
        assert float(resolver._coalesce_anchors["slug"]["start"]) == pytest.approx(103.0)

        changed = _dgo_mpd(
            start="103.000",
            pto="102000",
            period_id="period-changed",
            as_id="as-changed",
            rep_id="video-2",
        )
        resolver._apply_live_period_anchor("slug", changed)
        assert _period(changed).attrib["id"] == "period-changed"
        assert _coalesce_anchors_reps(resolver) == ("video-2",)
    finally:
        resolver.close()


def _coalesce_anchors_reps(resolver) -> tuple:
    anchor = resolver._coalesce_anchors["slug"]
    return tuple(anchor["adaptations"][0]["reps"])


def test_a2_anchor_requires_single_dynamic_period_lru_and_clear(tmp_path):
    resolver = _dgo_resolver(tmp_path)
    try:
        two = _dgo_mpd()
        two_copy = _dgo_mpd(period_id="period-2", as_id="as-2")
        two.append(two_copy.find("{urn:mpeg:dash:schema:mpd:2011}Period"))
        resolver._apply_live_period_anchor("multi", two)
        assert "multi" not in resolver._coalesce_anchors

        for idx in range(40):
            resolver._apply_live_period_anchor(f"slug-{idx}", _dgo_mpd(start=f"{100 + idx}.000", pto=f"{100000 + idx * 1000}"))
        assert len(resolver._coalesce_anchors) == resolver.ANCHOR_MAX_ENTRIES
        assert "slug-0" not in resolver._coalesce_anchors
        assert "slug-39" in resolver._coalesce_anchors

        resolver.clear_caches()
        assert resolver._coalesce_anchors == OrderedDict()
    finally:
        resolver.close()


# ── A3: parser puro y gestor M3U externo ──────────────────────────────────


def test_a3_parse_rejects_non_http_and_ignores_directives_and_dedupes():
    raw = (
        "#EXTM3U\n"
        '#EXTINF:-1 tvg-id="a" tvg-name="Canal Uno" tvg-logo="https://logos.invalid/1.png" group-title="Viejo",Canal Uno\n'
        "#KODIPROP:inputstream=x\n"
        "#EXTVLCOPT:http-user-agent=foo\n"
        "https://example.invalid/a.m3u8\n"
        "#EXTINF:-1,Canal Dos\n"
        "file:///tmp/dos.m3u8\n"
        "#EXTINF:-1,Canal Plugin\n"
        "plugin://plugin.video.foo/\n"
        "#EXTINF:-1,Canal SMB\n"
        "smb://server/share/x\n"
        "#EXTINF:-1,Canal RTMP\n"
        "rtmp://server/live\n"
        "#EXTINF:-1,Canal JS\n"
        "javascript:alert(1)\n"
        "#EXTINF:-1,Canal uno\n"
        "https://example.invalid/duplicado-por-nombre\n"
        "#EXTINF:-1 tvg-id=\"b\",Canal Tres\n"
        "http://example.invalid/c\n"
    )
    lines, count = custom_m3u.parse_and_sanitize_custom_m3u(raw, 'EXTERNA "1"\nTest')
    text = "\n".join(lines)
    assert count == 2
    assert "file://" not in text and "plugin://" not in text
    assert "smb://" not in text and "rtmp://" not in text and "javascript:" not in text
    assert "#KODIPROP" not in text and "#EXTVLCOPT" not in text
    assert 'group-title="EXTERNA 1 Test"' in text
    assert text.count(",Canal Uno") == 1
    assert ",Canal uno" not in text
    assert 'tvg-id="a"' in text
    assert 'tvg-id="b"' in text


def test_a3_parse_local_logos_only_missing_tvg_id_and_chno():
    raw = (
        '#EXTINF:-1 tvg-logo="https://logos.invalid/1.png",Canal Sin Id\n'
        "https://example.invalid/1.m3u8\n"
    )
    lines, count = custom_m3u.parse_and_sanitize_custom_m3u(
        raw, "EXTERNA 1", local_logos_only=True, start_chno=9100
    )
    assert count == 1
    assert lines[0].startswith("#EXTINF:")
    assert 'tvg-id=""' in lines[0]
    assert "tvg-logo=" not in lines[0]
    assert 'tvg-chno="9100"' in lines[0]
    assert 'group-title="EXTERNA 1"' in lines[0]
    assert lines[1] == "https://example.invalid/1.m3u8"


def test_a3_parse_rejects_crlf_inside_attribute():
    raw = '#EXTINF:-1 tvg-name="Canal\nRoto",Canal\nhttps://example.invalid/x\n'
    lines, count = custom_m3u.parse_and_sanitize_custom_m3u(raw, "EXTERNA 1")
    assert count == 0
    assert lines == []


def _fake_settings(values):
    def _get(key, default=""):
        return str(values.get(key, default))

    return _get


def _m3u_payload() -> bytes:
    return (
        "#EXTM3U\n"
        '#EXTINF:-1 tvg-id="ext1" tvg-name="Externo Uno",Externo Uno\n'
        "#KODIPROP:inputstream=x\n"
        "https://example.invalid/live/uno.m3u8\n"
        '#EXTINF:-1 tvg-id="ext2" tvg-name="Externo Dos",Externo Dos\n'
        "http://example.invalid/live/dos.m3u8\n"
    ).encode("utf-8")


def test_a3_manager_defaults_for_two_slots(monkeypatch, tmp_path):
    monkeypatch.setattr(custom_m3u, "get_addon_setting", _fake_settings({}))
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    assert manager._read_slot_config(1) == {
        "enabled": False,
        "url": "",
        "group": "EXTERNA 1",
    }
    assert manager._read_slot_config(2) == {
        "enabled": False,
        "url": "",
        "group": "EXTERNA 2",
    }
    assert manager.get_m3u_lines() == []
    assert manager.get_counts()["total"] == 0


def test_a3_manager_background_download_atomic_cache_counts_and_sanitized_status(monkeypatch, tmp_path):
    settings = {
        "enable_custom_m3u_1": "true",
        "custom_m3u_1_url": "https://example.invalid/list/privada.m3u",
        "custom_m3u_1_group": "EXTERNA 1",
        "enable_custom_m3u_2": "false",
        "custom_m3u_2_url": "",
        "custom_m3u_2_group": "EXTERNA 2",
    }
    monkeypatch.setattr(custom_m3u, "get_addon_setting", _fake_settings(settings))
    monkeypatch.setattr(
        custom_m3u.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeHttpResponse(_m3u_payload(), headers={}),
    )
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path, ttl_seconds=60.0)
    assert manager.refresh_async(force=True) is True
    assert manager.wait_for_idle(5.0) is True

    m3u_path = tmp_path / "custom_m3u_1.m3u"
    meta_path = tmp_path / "custom_m3u_1.meta.json"
    assert m3u_path.is_file() and meta_path.is_file()
    assert not list(tmp_path.glob(".*custom_m3u*"))
    meta_text = meta_path.read_text(encoding="utf-8")
    assert "https://example.invalid/list/privada.m3u" not in meta_text

    lines = manager.get_m3u_lines(local_logos_only=True)
    text = "\n".join(lines)
    assert text.count("#EXTINF") == 2
    assert "#KODIPROP" not in text
    assert 'group-title="EXTERNA 1"' in text
    assert lines[-1] == "http://example.invalid/live/dos.m3u8"

    counts = manager.get_counts()
    assert counts["custom_m3u_1"] == 2
    assert counts["slot1"] == 2
    assert counts["total"] == 2

    status = manager.get_status()
    assert status["enabled"] is True
    slot1 = status["slots"]["1"]
    assert slot1["host"] == "example.invalid"
    assert slot1["enabled"] is True
    assert slot1["count"] == 2
    assert isinstance(slot1["age_seconds"], int)
    status_text = json.dumps(status)
    assert "https://example.invalid/list/privada.m3u" not in status_text
    assert "/list/privada.m3u" not in status_text


def test_a3_manager_error_cooldown_does_not_spam(monkeypatch, tmp_path):
    settings = {
        "enable_custom_m3u_1": "true",
        "custom_m3u_1_url": "https://example.invalid/falla.m3u",
        "custom_m3u_1_group": "EXTERNA 1",
    }
    monkeypatch.setattr(custom_m3u, "get_addon_setting", _fake_settings(settings))
    calls = []

    def _fail(*a, **k):
        calls.append(1)
        raise custom_m3u.urllib.error.URLError("sin red")

    monkeypatch.setattr(custom_m3u.urllib.request, "urlopen", _fail)
    manager = custom_m3u.CustomM3uManager(profile_dir=tmp_path)
    assert manager.refresh_async(force=True) is True
    assert manager.wait_for_idle(5.0) is True
    assert len(calls) == 1
    assert manager.refresh_async(force=True) is False
    assert len(calls) == 1
    assert manager.get_status()["slots"]["1"]["error"] == "URLError"


# ── A3: settings.xml, i18n e integración HTTP ─────────────────────────────


def test_a3_settings_defaults_and_i18n_ids_exist():
    root = ET.parse(str(ADDON_DIR / "resources" / "settings.xml")).getroot()
    expected = {
        "enable_custom_m3u_1": "false",
        "custom_m3u_1_url": "",
        "custom_m3u_1_group": "EXTERNA 1",
        "enable_custom_m3u_2": "false",
        "custom_m3u_2_url": "",
        "custom_m3u_2_group": "EXTERNA 2",
    }
    for sid, default in expected.items():
        node = root.find(f".//setting[@id='{sid}']")
        assert node is not None
        assert node.attrib.get("default") == default
        assert (node.findtext("default") or "") == default

    for lang in ("es_es", "en_gb"):
        po = ADDON_DIR / "resources" / "language" / f"resource.language.{lang}" / "strings.po"
        text = po.read_text(encoding="utf-8")
        for sid in range(32200, 32207):
            assert f'msgctxt "#{sid}"' in text


def test_a3_http_playlist_appends_custom_lines_and_status_reports_total(monkeypatch, tmp_path):
    class _StubMgr:
        def get_m3u_lines(self, local_logos_only=False):
            return [
                '#EXTINF:-1 tvg-id="" tvg-name="Externo" group-title="EXTERNA 1",Externo',
                "https://example.invalid/externo.m3u8",
            ]

        def get_counts(self):
            return {"custom_m3u_1": 1, "custom_m3u_2": 0, "slot1": 1, "slot2": 0, "total": 1}

    stub = _StubMgr()
    monkeypatch.setattr(http_server, "get_custom_m3u_manager", lambda *a, **k: stub)
    monkeypatch.setattr(http_server, "get_default_vault", lambda: SimpleNamespace())
    monkeypatch.setattr(http_server.FlowProxyHandler, "_disney_or_none", classmethod(lambda cls: None))
    monkeypatch.setattr(http_server.FlowProxyHandler, "get_dgo_resolver", classmethod(lambda cls: None))
    monkeypatch.setattr(http_server, "save_playlist_snapshot", lambda *a, **k: True)
    monkeypatch.setattr(http_server, "_get_cached_profile_dir", lambda: tmp_path)
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda: False)
    monkeypatch.setattr(http_server, "get_epg_provider", lambda: SimpleNamespace(_disk_path=None, _disk_mtime=0.0, _synthetic_mtime=0.0))
    http_server._clear_m3u_cache()

    magma = SimpleNamespace(
        enabled=True,
        get_channels=lambda: {},
        get_stream_headers=lambda: "",
    )
    resolver = SimpleNamespace(_slug_mappings={}, _mappings_version=1, local_logos_only=False)
    h, cap = _make_handler("/playlist.m3u", resolver=resolver)
    h.magma_resolver = magma
    h._serve_m3u()
    body = cap.body.getvalue().decode("utf-8")
    assert body.splitlines()[-2:] == [
        '#EXTINF:-1 tvg-id="" tvg-name="Externo" group-title="EXTERNA 1",Externo',
        "https://example.invalid/externo.m3u8",
    ]
    assert cap.status == 200

    h2, cap2 = _make_handler("/status", resolver=resolver)
    h2.magma_resolver = magma
    h2._handle_request()
    assert cap2.status == 200
    doc = json.loads(cap2.body.getvalue().decode("utf-8"))
    assert doc["counts"]["custom_m3u"] == 1
    assert doc["counts"]["total"] == 1
