"""Batería 1A — M3U Flow/MAGMA, catálogo y resolución JWT (v2.0.0).

100 % offline: todo el tráfico HTTP se sustituye por pools falsos y los biggest
archivos de datos se leen directamente desde ``resources/lib``.  Los módulos
bajo test se importan de forma diferida (dentro de ``_m``) para que la
recolección nunca dependa de que otros agentes estén editando ``resources/lib``.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import re
import sys
import time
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
    """Importación diferida y cacheada de un módulo bajo test."""
    if dotted not in _MODULES:
        _MODULES[dotted] = importlib.import_module(dotted)
    return _MODULES[dotted]


def _json(name: str):
    return json.loads((LIB_DIR / name).read_text(encoding="utf-8"))


def _jwt_location(exp: int, iat: int = 0, token: str = "tok_offline") -> str:
    payload = {"exp": exp}
    if iat:
        payload["iat"] = iat
    part = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    jwt = f"eyJhbGciOiJIUzI1NiJ9.{part}.firma_offline"
    return (
        f"https://edge.example.invalid/{token}_{jwt}/live/c7eds/ElTrece/"
        "SA_Live_dash_enc/ElTrece.mpd"
    )


class _VaultStub:
    """Bóveda mínima: expone exactamente lo que _build_m3u_payload consulta."""

    def __init__(self, keyed_slugs=()):
        self.keyed_slugs = set(keyed_slugs)
        self._version = 1

    def get_kodiprop(self, slug):
        if slug in self.keyed_slugs:
            return "#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|redacted"
        return None

    def get_clearkey_hex(self, slug):
        return None


class _EmptyMagma:
    """Simula el toggle ``magma_enabled=false`` (categoría [17] vacía)."""

    _channels_version = 0

    def get_channels(self):
        return {}

    def get_stream_headers(self):
        return ""


class _RealMagmaStub:
    """MAGMA real, pero sin red: sólo el catálogo y los headers."""

    def __init__(self):
        channels = _json("magma_channels.json")
        self._channels_version = 1
        self._channels = channels
        from resources.lib.magma_resolver import MAGMA_STREAM_HEADERS
        self._headers = MAGMA_STREAM_HEADERS

    def get_channels(self):
        return self._channels

    def get_stream_headers(self):
        return self._headers


def _make_handler(monkeypatch, mappings, keyed_slugs=(), magma=None, disney=None,
                  path=None, vault=None):
    http_server = _m("resources.lib.http_server")
    http_server._clear_m3u_cache()
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = path or "/playlist.m3u"
    handler.command = "GET"
    handler.close_connection = False
    handler.headers = {"Host": "127.0.0.1:18080"}
    handler.server = SimpleNamespace(server_port=18080)
    handler.wfile = BytesIO()
    handler.last_status = None
    handler.send_response = lambda status, *a, **k: setattr(handler, "last_status", int(status))
    handler.send_header = lambda key, value: None
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(handler, "last_status", int(code))
    handler._write_body = lambda data: handler.wfile.write(data) or True
    handler.resolver = SimpleNamespace(
        _slug_mappings=mappings,
        _mappings_version=1,
        local_logos_only=False,
    )
    handler.magma_resolver = magma if magma is not None else _RealMagmaStub()
    vault = vault if vault is not None else _VaultStub(keyed_slugs)
    monkeypatch.setattr(http_server, "get_default_vault", lambda: vault)
    monkeypatch.setattr(
        http_server.FlowProxyHandler,
        "_disney_or_none",
        classmethod(lambda cls: disney),
    )
    return handler


def _serve(monkeypatch, mappings, keyed_slugs=(), magma=None, disney=None, vault=None):
    handler = _make_handler(monkeypatch, mappings, keyed_slugs, magma, disney, vault=vault)
    handler._serve_m3u()
    return handler.wfile.getvalue().decode("utf-8")


def _entries(text):
    """Agrupa el M3U en bloques EXTINF + KODIPROP + URL."""
    entries, current = [], []
    for line in text.splitlines():
        if line.startswith("#EXTINF:"):
            if current:
                entries.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        entries.append(current)
    return entries


# ── Catálogo de datos (sin imports de módulos bajo test) ───────────────────

def test_catalog_flow_has_360_unique_channels():
    mappings = _json("slug_mappings.json")
    flow = [k for k in mappings if not k.startswith("clear:")]
    assert len(flow) == 360
    assert len(set(flow)) == 360


def test_catalog_magma_has_63_channels():
    channels = _json("magma_channels.json")
    assert len(channels) == 63
    assert sum(1 for meta in channels.values() if meta.get("enabled", True)) == 53
    assert sum(1 for v in channels.values() if not v.get("enabled", True)) == 10
    assert all(str(meta.get("lava_id", "")).strip() for meta in channels.values())


def test_catalog_flow_and_magma_total_423_without_collisions():
    flow = {k for k in _json("slug_mappings.json") if not k.startswith("clear:")}
    magma_raw = _json("magma_channels.json")
    magma = set(magma_raw)
    magma_enabled = {k for k, v in magma_raw.items() if v.get("enabled", True)}
    assert not (flow & magma)
    assert len(flow | magma) == 423
    assert len(flow | magma_enabled) == 413


def test_catalog_has_exactly_six_60fps_channels():
    mappings = _json("slug_mappings.json")
    fps = sorted(k for k in mappings if "60fps" in k)
    assert len(fps) == 6
    assert "cazetv-live-1-60fps" in fps
    assert "dsports-60fps" in fps


def test_catalog_has_nine_mexico_channels():
    mappings = _json("slug_mappings.json")
    mex = [
        k for k in mappings
        if "mexico" in k or k in (
            "tudn", "zona-tudn", "canal-5-mx", "canal-de-las-estrellas", "novelas-televisa",
        )
    ]
    assert len(mex) == 9


def test_catalog_novelas_televisa_is_hls():
    meta = _json("slug_mappings.json")["novelas-televisa"]
    assert meta["manifest_type"] == "hls"
    assert meta["direct_url"].startswith("https://")


def test_catalog_direct_urls_never_use_plain_http():
    mappings = _json("slug_mappings.json")
    direct = [v["direct_url"] for v in mappings.values() if isinstance(v, dict) and v.get("direct_url")]
    assert len(direct) >= 14
    assert all(url.startswith("https://") for url in direct)


def test_epg_ids_contains_382_legacy_entries():
    epg_ids = _json("epg_ids.json")
    assert len(epg_ids) == 382
    assert epg_ids["garagetv"] == "El Garage Tv.ar"
    assert epg_ids["clear:9-nordeste"] == "9-nordeste.local"


# ── M3U generado ───────────────────────────────────────────────────────────

def test_serve_m3u_emits_413_unique_entries(monkeypatch):
    mappings = _json("slug_mappings.json")
    text = _serve(monkeypatch, mappings)
    entries = _entries(text)
    assert len(entries) == 413
    urls = [entry[-1] for entry in entries]
    assert len(urls) == 413
    assert len(set(urls)) == 413


def test_serve_m3u_magma_disabled_leaves_360_channels(monkeypatch):
    mappings = _json("slug_mappings.json")
    text = _serve(monkeypatch, mappings, magma=_EmptyMagma())
    extinf = [line for line in text.splitlines() if line.startswith("#EXTINF:")]
    assert len(extinf) == 360
    assert 'group-title="[17] MAGMA"' not in text


def test_serve_m3u_every_entry_has_group_title(monkeypatch):
    text = _serve(monkeypatch, _json("slug_mappings.json"))
    extinf = [line for line in text.splitlines() if line.startswith("#EXTINF:")]
    assert len(extinf) == 413
    assert all('group-title="' in line for line in extinf)
    assert sum('group-title="[17] MAGMA"' in line for line in extinf) == 53


def test_serve_m3u_emits_magma_hls_entries(monkeypatch):
    text = _serve(monkeypatch, _json("slug_mappings.json"))
    magma_entries = [e for e in _entries(text) if 'group-title="[17] MAGMA"' in e[0]]
    assert len(magma_entries) == 53
    for entry in magma_entries:
        assert not any(line.startswith("#KODIPROP:inputstream.adaptive") for line in entry)
        assert not any(line.startswith("#KODIPROP:inputstream=") for line in entry)
        assert "/kodi/magma/" in entry[-1]
        assert "|User-Agent=Magma%20Player/10" in entry[-1]


def test_serve_m3u_emits_60fps_and_mexico_entries(monkeypatch):
    mappings = _json("slug_mappings.json")
    text = _serve(monkeypatch, mappings)
    by_id = {e[0].split('tvg-id="')[1].split('"')[0]: e for e in _entries(text)}
    for slug in ("cazetv-live-1-60fps", "dsports-60fps", "fox-sports-mexico", "tudn", "canal-5-mx"):
        tvg_id = mappings[slug].get("tvg_id") or _json("epg_ids.json").get(slug) or slug
        assert tvg_id in by_id, slug
    assert "#KODIPROP:inputstream.adaptive.manifest_type=mpd" in by_id[
        mappings["dsports-60fps"]["tvg_id"]
    ]


def test_serve_m3u_novelas_entry_is_hls(monkeypatch):
    mappings = _json("slug_mappings.json")
    text = _serve(monkeypatch, mappings)
    tvg_id = mappings["novelas-televisa"]["tvg_id"]
    entry = next(e for e in _entries(text) if f'tvg-id="{tvg_id}"' in e[0])
    assert "#KODIPROP:inputstream.adaptive.manifest_type=hls" in entry
    assert mappings["novelas-televisa"]["direct_url"] in entry


def test_serve_m3u_uses_legacy_epg_ids_and_slug_fallback(monkeypatch):
    mappings = {
        "america-tv": {"canonical_name": "América TV"},
        "garagetv": {"canonical_name": "Garagetv", "tvg_logo": "https://example.invalid/garagetv.png"},
        "canal-sin-epg": {"canonical_name": "Canal Sin EPG"},
    }
    text = _serve(monkeypatch, mappings, keyed_slugs=("america-tv",), magma=_EmptyMagma())
    assert 'tvg-id="AmericaTV.ar" tvg-name="América TV"' in text
    assert 'tvg-id="El Garage Tv.ar" tvg-name="Garagetv"' in text
    assert 'tvg-id="canal-sin-epg" tvg-name="Canal Sin EPG"' in text
    assert 'tvg-logo="http://127.0.0.1:18080/logo/garagetv"' in text


def test_serve_m3u_keyed_channel_gets_six_kodiprops_with_manual_osd(monkeypatch):
    mappings = {"america-tv": {"canonical_name": "América TV"}}
    text = _serve(monkeypatch, mappings, keyed_slugs=("america-tv",), magma=_EmptyMagma())
    entry = _entries(text)[0]
    assert sum(line.startswith("#KODIPROP:") for line in entry) == 6
    assert "#KODIPROP:inputstream=inputstream.adaptive" in entry
    assert "#KODIPROP:inputstream.adaptive.manifest_type=mpd" in entry
    assert "#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd" in entry
    assert "#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|redacted" in entry


def test_serve_m3u_headers_use_origin_without_trailing_slash(monkeypatch):
    mappings = {"america-tv": {"canonical_name": "América TV"}}
    text = _serve(monkeypatch, mappings, magma=_EmptyMagma())
    assert "Origin=https%3A//portal.app.flow.com.ar&" in text
    assert "Origin=https%3A//portal.app.flow.com.ar/&" not in text
    assert "Referer=https%3A//portal.app.flow.com.ar/" in text


def test_serve_m3u_counts_only_own_playlist_requests(monkeypatch):
    mappings = {"america-tv": {"canonical_name": "América TV"}}
    handler = _make_handler(monkeypatch, mappings, magma=_EmptyMagma())
    handler._serve_m3u()
    assert handler.server.playlist_request_count == 1
    handler._serve_m3u()
    assert handler.server.playlist_request_count == 2

    other = _make_handler(
        monkeypatch, mappings, magma=_EmptyMagma(), path="/channels.m3u"
    )
    other._serve_m3u()
    assert getattr(other.server, "playlist_request_count", 0) == 0


# ── JWT / TTL / reloj ──────────────────────────────────────────────────────

def test_extract_exp_reads_jwt_payload_without_validating_signature():
    flow_proxy = _m("resources.lib.flow_proxy")
    exp = int(time.time()) + 1800
    assert flow_proxy.FlowProxyResolver.extract_exp(_jwt_location(exp)) == exp


def test_extract_exp_returns_none_without_token():
    flow_proxy = _m("resources.lib.flow_proxy")
    assert flow_proxy.FlowProxyResolver.extract_exp("https://cdn.example.invalid/live/a.mpd") is None


def test_effective_ttl_applies_300_second_safety_margin():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    exp = int(time.time()) + 1800
    ttl = resolver.effective_ttl(_jwt_location(exp))
    assert ttl is not None
    assert 1480 <= ttl <= 1500  # 1800 - 300 = 1500


def test_effective_ttl_rejects_expired_token():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver()
    exp = int(time.time()) - 100
    assert resolver.effective_ttl(_jwt_location(exp)) is None


def test_effective_ttl_accepts_explicit_wall_now_from_cdn_date():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(cache_ttl_seconds=3600.0)
    exp = int(time.time()) - 10_000
    assert resolver.effective_ttl(_jwt_location(exp)) is None
    cdn_now = exp - 1800
    ttl = resolver.effective_ttl(_jwt_location(exp), wall_now=cdn_now)
    assert ttl is not None
    assert 1480 <= ttl <= 1500  # 1800 - 300 = 1500


def test_cdn_date_header_is_parsed_to_epoch():
    import email.utils
    flow_proxy = _m("resources.lib.flow_proxy")
    epoch = 1_800_000_000
    headers = {"Date": email.utils.formatdate(epoch, usegmt=True)}
    assert flow_proxy._cdn_now_from_headers(headers) == pytest.approx(float(epoch), abs=2.0)


def test_cdn_date_header_invalid_returns_none():
    flow_proxy = _m("resources.lib.flow_proxy")
    assert flow_proxy._cdn_now_from_headers({"Date": "fecha-invalida"}) is None
    assert flow_proxy._cdn_now_from_headers(None) is None


def test_clock_before_2023_is_treated_as_extreme_skew():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver()
    location = _jwt_location(1_650_000_000)
    assert resolver._extreme_clock_skew(location, local_now=1_500_000_000.0) is True


def test_recently_expired_token_is_not_extreme_skew():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver()
    now = 1_800_000_000.0
    location = _jwt_location(int(now) - 300)
    assert resolver._extreme_clock_skew(location, local_now=now) is False


def test_direct_url_resolution_never_touches_http_pool(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver()
    url = "https://televisa.example.invalid/live/3000.m3u8"
    resolver._slug_mappings = {"canal-directo": {"canonical_name": "Directo", "direct_url": url}}

    def _forbidden(*args, **kwargs):
        raise AssertionError("direct_url no debe invocar HTTP")

    monkeypatch.setattr(resolver._http_pool, "request", _forbidden)
    assert resolver.resolve_stream("canal-directo") == url


# ── Promoción FHD (_wl) gobernada por prefer_fhd_wl / perfil ────────────────

def test_prefer_fhd_explicit_true_enables_wl_probe():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True)
    assert resolver._should_probe_fhd_wl() is True


def test_prefer_fhd_explicit_false_disables_wl_probe():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(prefer_fhd_wl=False)
    assert resolver._should_probe_fhd_wl() is False


def test_refresh_settings_honours_explicit_fhd_override(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(prefer_fhd_wl=False)

    class _Addon:
        def getSetting(self, key):
            return "true" if key == "prefer_fhd_wl" else ""

    fake_xbmcaddon = SimpleNamespace(Addon=lambda _id: _Addon())
    monkeypatch.setattr(flow_proxy, "xbmcaddon", fake_xbmcaddon)
    resolver.refresh_settings()
    assert resolver.prefer_fhd_wl is False  # el override explícito gana al setting


def test_refresh_settings_reads_fhd_from_addon_when_auto():
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver()

    class _Addon:
        def getSetting(self, key):
            return {
                "prefer_fhd_wl": "true",
                "local_logos_only": "false",
                "cache_ttl_hours": "2",
            }.get(key, "")

    fake_xbmcaddon = SimpleNamespace(Addon=lambda _id: _Addon())
    monkeypatch = pytest.MonkeyPatch.context()
    with monkeypatch as mp:
        mp.setattr(flow_proxy, "xbmcaddon", fake_xbmcaddon)
        resolver.refresh_settings()
        assert resolver.prefer_fhd_wl is True
        assert resolver.cache_ttl == 7200.0


def test_device_profile_auto_resolves_fhd_by_tier():
    device_profile = _m("resources.lib.device_profile")
    assert device_profile.resolve_bool_with_profile("auto", True) is True
    assert device_profile.resolve_bool_with_profile("auto", False) is False
    assert device_profile.resolve_bool_with_profile("true", False) is True
    assert device_profile.resolve_bool_with_profile("false", True) is False
    assert device_profile.get_device_profile(mode_override="high").prefer_fhd_wl_default is True
    assert device_profile.get_device_profile(mode_override="light").prefer_fhd_wl_default is False


def test_fhd_probe_caches_result_and_bounds_request(monkeypatch):
    flow_proxy = _m("resources.lib.flow_proxy")
    resolver = flow_proxy.FlowProxyResolver(prefer_fhd_wl=True)
    calls = []
    mpd = b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><Representation width="1920" height="1080"/></MPD>'

    class _Pool:
        def request(self, method, url, **kwargs):
            calls.append((method, url, kwargs))
            return SimpleNamespace(status=206, body=mpd, headers={})

    monkeypatch.setattr(resolver, "_http_pool", _Pool())
    url = "https://edge.example.invalid/tok_offline/live/x/SA_Live_dash_enc_wl/x.mpd"
    assert resolver._probe_fhd_variant(url) is True
    assert resolver._probe_fhd_variant(url) is True
    assert len(calls) == 1  # segundo resultado servido desde caché LRU
    assert calls[0][2]["max_bytes"] == flow_proxy.FlowProxyResolver.FHD_PROBE_MAX_BYTES


def test_m3u_emits_slug_img_when_local_logos_only_without_tvg_logo_url(monkeypatch):
    http_server = _m("resources.lib.http_server")
    mappings = {
        "telefe-hd": {
            "canonical_name": "Telefe HD",
            "group_title": "[01] AIRE",
            "tvg_id": "telefe-hd",
        },
        "sin-logo": {
            "canonical_name": "Sin Logo",
            "group_title": "[01] AIRE",
            "tvg_id": "sin-logo",
        },
    }
    magma_channels = {
        "magma-slug": {
            "canonical_name": "Magma Slug",
            "group_title": "[17] MAGMA",
        },
    }
    payload_bytes, _etag = http_server.FlowProxyHandler._build_m3u_payload(
        base_url="http://127.0.0.1:18080",
        mappings=mappings,
        vault=_VaultStub(),
        epg_ids={},
        magma_channels=magma_channels,
        local_logos_only=True,
        cached_logo_files={"telefe-hd.img", "magma-slug.img"},
    )
    m3u = payload_bytes.decode("utf-8")
    entries = {block[0]: block for block in _entries(m3u)}
    telefe_line = next(k for k in entries if "Telefe HD" in k)
    sin_logo_line = next(k for k in entries if "Sin Logo" in k)
    magma_line = next(k for k in entries if "Magma Slug" in k)
    assert 'tvg-logo="http://127.0.0.1:18080/logo/telefe-hd"' in telefe_line
    assert "tvg-logo=" not in sin_logo_line
    assert 'tvg-logo="http://127.0.0.1:18080/logo/magma-slug"' in magma_line


# ── Canales direct_url cifrados: key_id público (default_KID del MPD) ──────

DIRECT_URL_KEY_IDS = {
    "cazetv-live-1-60fps": "34475edab991ad5e92548aebd710410a",
    "cazetv-live-2-60fps": "ac7abaa9c9481aacfbdac64fc3ec3312",
    "dsports-2-60fps": "0db71325e4256f5f16b348b3b1b7832a",
    "dsports-60fps": "f836853d8eac19446ed9535f5fc568b1",
    "dsports-colombia-60fps": "f8b207c10f3f76aeba32a360ec52b9e4",
    "fox-one-usa-60fps": "f6564ec2aee819046328a0e153be574d",
    "fox-sports-2-mexico": "8836fb04d62dc64c9f8a39ef8640d5eb",
    "fox-sports-3-mexico": "11c8c1c2ef0385cf1e64d44bb9c3a395",
    "fox-sports-mexico": "2fbdaa3bea0d0323ae011b318d1db716",
    "fox-sports-premium-mexico": "9f327d24c66fbd84e15ab5c9ead7c7a4",
}


def _synthetic_key(slug: str) -> str:
    """Clave sintética de test (nunca un secreto real)."""
    return hashlib.sha256(f"synthetic:{slug}".encode("utf-8")).hexdigest()[:32]


def _write_vault(tmp_path, slugs, name="vault.json"):
    flow_keys = _m("resources.lib.flow_keys")
    keys = {
        DIRECT_URL_KEY_IDS[slug]: {
            "key": _synthetic_key(slug),
            "name": slug,
            "aliases": [slug],
        }
        for slug in slugs
    }
    path = tmp_path / name
    path.write_text(json.dumps({"keys": keys}), encoding="utf-8")
    return flow_keys.FlowKeyVault(custom_vault_path=path)


def _direct_url_mappings(slugs=None):
    all_mappings = _json("slug_mappings.json")
    return {
        slug: dict(all_mappings[slug])
        for slug in (slugs if slugs is not None else DIRECT_URL_KEY_IDS)
    }


def _expected_prop(slug: str) -> str:
    kid = DIRECT_URL_KEY_IDS[slug]
    return (
        "#KODIPROP:inputstream.adaptive.drm_legacy="
        f"org.w3.clearkey|{kid}:{_synthetic_key(slug)}"
    )


def test_catalog_direct_url_key_ids_are_public_default_kids_only():
    mappings = _json("slug_mappings.json")
    for slug, kid in DIRECT_URL_KEY_IDS.items():
        meta = mappings[slug]
        assert meta["key_id"] == kid
        assert re.fullmatch(r"[0-9a-f]{32}", kid)
        assert ":" not in kid
        assert meta["direct_url"].startswith("https://")


def test_vault_key_id_fast_path_normalizes_and_skips_legacy_indexes(tmp_path):
    slug = "fox-sports-mexico"
    kid = DIRECT_URL_KEY_IDS[slug]
    vault = _write_vault(tmp_path, [slug])
    # Sin índices legacy: sólo el key_id puede resolver la clave.
    vault._slug_to_kid = {}
    vault._chid_to_kid = {}
    messy_key_id = "-".join(kid.upper()[i:i + 4] for i in range(0, 32, 4))
    expected = f"{kid}:{_synthetic_key(slug)}"

    assert vault.get_clearkey_hex_for_channel("no-existe", key_id=messy_key_id) == expected
    assert vault.get_kodiprop_for_channel("no-existe", key_id=messy_key_id) == (
        f"#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|{expected}"
    )
    # Compatibilidad total cuando key_id no viene.
    assert vault.get_clearkey_hex_for_channel("no-existe", key_id="") is None
    assert vault.get_clearkey_hex_for_channel("no-existe", key_id="deadbeef") is None


def test_playlist_m3u_emits_clearkey_for_all_ten_direct_url_key_id_channels(
    monkeypatch, tmp_path
):
    mappings = _direct_url_mappings()
    vault = _write_vault(tmp_path, list(DIRECT_URL_KEY_IDS))
    text = _serve(monkeypatch, mappings, magma=_EmptyMagma(), vault=vault)
    entries = _entries(text)
    by_url = {entry[-1]: entry for entry in entries}

    assert len(entries) == len(DIRECT_URL_KEY_IDS)
    for slug, meta in mappings.items():
        entry = by_url[meta["direct_url"]]
        assert "#KODIPROP:inputstream.adaptive.manifest_type=mpd" in entry
        assert _expected_prop(slug) in entry


def test_playlist_m3u_omits_drm_legacy_when_key_ids_absent_from_vault(
    monkeypatch, tmp_path
):
    mappings = _direct_url_mappings()
    vault = _write_vault(tmp_path, [], name="empty_vault.json")
    text = _serve(monkeypatch, mappings, magma=_EmptyMagma(), vault=vault)
    entries = _entries(text)

    assert len(entries) == len(DIRECT_URL_KEY_IDS)
    for entry in entries:
        assert not any(
            line.startswith("#KODIPROP:inputstream.adaptive.drm_legacy=")
            for line in entry
        )
        assert "#KODIPROP:inputstream.adaptive.manifest_type=mpd" in entry


def test_api_clearkey_resolves_key_id_and_omits_when_key_id_absent(
    monkeypatch, tmp_path
):
    slug = "fox-sports-premium-mexico"
    mappings = _direct_url_mappings([slug])
    vault = _write_vault(tmp_path, [slug])
    handler = _make_handler(
        monkeypatch, mappings, magma=_EmptyMagma(), vault=vault,
        path=f"/api/clearkey/{slug}",
    )
    handler._handle_request()
    doc = json.loads(handler.wfile.getvalue().decode("utf-8"))

    assert handler.last_status == 200
    assert doc["slug"] == slug
    assert doc["found"] is True
    assert doc["drm_legacy"] == (
        f"org.w3.clearkey|{DIRECT_URL_KEY_IDS[slug]}:{_synthetic_key(slug)}"
    )

    empty_vault = _write_vault(tmp_path, [], name="empty_vault.json")
    handler = _make_handler(
        monkeypatch, mappings, magma=_EmptyMagma(), vault=empty_vault,
        path=f"/api/clearkey/{slug}",
    )
    handler._handle_request()
    doc = json.loads(handler.wfile.getvalue().decode("utf-8"))

    assert doc["found"] is False
    assert doc["drm_legacy"] == ""


def test_api_channels_exposes_drm_legacy_for_key_id_and_omits_without_vault(
    monkeypatch, tmp_path
):
    http_server = _m("resources.lib.http_server")
    utils = _m("resources.lib.utils")
    monkeypatch.setattr(http_server, "disney_active", lambda *a, **k: False)
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda *a, **k: False)
    monkeypatch.setattr(http_server, "_get_epg_ids", lambda: {})
    monkeypatch.setattr(
        utils,
        "get_addon_setting",
        lambda key, default="": "false" if key == "magma_enabled" else default,
    )

    mappings = _direct_url_mappings()
    vault = _write_vault(tmp_path, list(DIRECT_URL_KEY_IDS))
    handler = _make_handler(
        monkeypatch, mappings, magma=_EmptyMagma(), vault=vault,
        path="/api/channels?source=flow",
    )
    handler._handle_request()
    doc = json.loads(handler.wfile.getvalue().decode("utf-8"))
    by_slug = {item["slug"]: item for item in doc["channels"]}

    assert handler.last_status == 200
    assert set(by_slug) == set(DIRECT_URL_KEY_IDS)
    for slug, expected_kid in DIRECT_URL_KEY_IDS.items():
        item = by_slug[slug]
        assert item["key_id"] == expected_kid
        assert item["drm_legacy"] == (
            f"org.w3.clearkey|{expected_kid}:{_synthetic_key(slug)}"
        )

    empty_vault = _write_vault(tmp_path, [], name="empty_vault.json")
    handler = _make_handler(
        monkeypatch, mappings, magma=_EmptyMagma(), vault=empty_vault,
        path="/api/channels?source=flow",
    )
    handler._handle_request()
    raw_body = handler.wfile.getvalue().decode("utf-8")
    doc = json.loads(raw_body)

    assert handler.last_status == 200
    for item in doc["channels"]:
        assert "drm_legacy" not in item
    assert "clearkey" not in raw_body.lower()
