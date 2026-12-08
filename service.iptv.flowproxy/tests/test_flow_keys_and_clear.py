"""Batería 1B — Bóveda ClearKey Flow, saneamiento MPD y ruta /kodi/clear/.

Todos los tests son rápidos y 100 % offline.  Los módulos bajo test se importan
de forma diferida para no interferir con los agentes que escriben resources/lib.
"""

from __future__ import annotations

import importlib
import json
import os
import stat
import sys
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


KID = "4aa8ec10f92b212c0cbaaa8e0591b468"
KEY = "17985aeaac30e62e6dad45f4df84cc2c"
KID2 = "3d7afc43dab940d699b61466b245369f"
KEY2 = "712b5165ff990156e6c9e580b0b4df59"

MPD_NO_DRM = """<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" minBufferTime="PT1.5S">
  <Period id="0" start="PT0S">
    <AdaptationSet id="0" contentType="video" mimeType="video/mp4">
      <Representation id="v0" bandwidth="2500000" width="1280" height="720"/>
    </AdaptationSet>
  </Period>
</MPD>
"""

MPD_WITH_DRM = MPD_NO_DRM.replace(
    "    <AdaptationSet",
    '    <ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030e4d41808" '
    'cenc:default_KID="%s"/>\n    <AdaptationSet' % KID,
)


def _vault_payload(**extra):
    doc = {
        "keys": {
            KID: {
                "key": KEY,
                "channel_id": "america-tv",
                "name": "America TV",
                "aliases": ["america", "canal-13"],
            },
            KID2.upper(): {"key": KEY2.upper(), "channel_id": "telefe"},
        }
    }
    doc.update(extra)
    return doc


def _write_vault(tmp_path, payload):
    path = tmp_path / "flow_keys_vault.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _vault(tmp_path, payload=None):
    flow_keys = _m("resources.lib.flow_keys")
    path = _write_vault(tmp_path, payload if payload is not None else _vault_payload())
    return flow_keys.FlowKeyVault(custom_vault_path=path), path


def _count(vault, name):
    """Compatibilidad con la API: contadores como método o como property."""
    value = getattr(vault, name)
    return value() if callable(value) else value


# ── Carga y filtrado ────────────────────────────────────────────────────────

def test_vault_loads_valid_hex_keys(tmp_path):
    vault, _ = _vault(tmp_path)
    assert _count(vault, "key_count") == 2
    assert vault.get_key(KID) == KEY


def test_vault_filters_http_cache_and_key_history_bloat(tmp_path):
    payload = _vault_payload(
        http_cache={"https://cdn.example.invalid/a.mpd": "b" * 10000},
        key_history=[{"kid": "not-hex", "key": "also-not-hex"}] * 100,
    )
    vault, _ = _vault(tmp_path, payload)
    assert _count(vault, "key_count") == 2
    assert vault.get_key("not-hex") is None


def test_vault_rejects_non_hex_kid_and_key(tmp_path):
    payload = {
        "keys": {
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz": {"key": KEY},
            KID: {"key": "not-a-hex-key"},
            "short-kid": {"key": KEY},
        }
    }
    vault, _ = _vault(tmp_path, payload)
    assert _count(vault, "key_count") == 0
    assert vault.get_key(KID) is None


def test_vault_normalizes_dashes_and_uppercase(tmp_path):
    payload = {"keys": {KID.upper(): {"key": KEY.upper()}}}
    vault, _ = _vault(tmp_path, payload)
    assert vault.get_key(KID.replace("-", "")) == KEY
    assert vault.get_clearkey_hex(KID.upper()) == f"{KID}:{KEY}"


def test_vault_accepts_string_key_entries(tmp_path):
    payload = {"keys": {KID: KEY}}
    vault, _ = _vault(tmp_path, payload)
    assert vault.get_clearkey_hex(KID) == f"{KID}:{KEY}"


def test_vault_aliases_are_resolvable(tmp_path):
    vault, _ = _vault(tmp_path)
    expected = f"{KID}:{KEY}"
    for alias in ("america-tv", "America TV", "america", "canal-13", KID):
        assert vault.get_clearkey_hex(alias) == expected


def test_vault_slug_count_includes_aliases(tmp_path):
    vault, _ = _vault(tmp_path)
    assert _count(vault, "slug_count") >= 5


def test_get_kodiprop_contains_clearkey_drm_legacy(tmp_path):
    vault, _ = _vault(tmp_path)
    prop = vault.get_kodiprop("america-tv")
    assert prop is not None
    assert prop.startswith("#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|")
    assert f"{KID}:{KEY}" in prop


def test_get_kodiprop_unknown_identifier_is_none(tmp_path):
    vault, _ = _vault(tmp_path)
    assert vault.get_kodiprop("canal-inexistente") is None
    assert vault.get_clearkey_hex("") is None


def test_vault_reads_are_lock_free(tmp_path):
    """Las lecturas no adquieren el lock de escritura (swap atómico)."""
    vault, _ = _vault(tmp_path)

    class _ForbiddenLock:
        def acquire(self, *args, **kwargs):
            raise AssertionError("lectura de bóveda tomó el lock")

        def release(self):
            return None

    vault._lock = _ForbiddenLock()
    assert vault.get_key(KID) == KEY
    assert vault.get_clearkey_hex("america-tv") == f"{KID}:{KEY}"
    assert vault.get_kodiprop(KID) is not None


def test_vault_force_load_swaps_dictionary_atomically(tmp_path):
    vault, path = _vault(tmp_path)
    old_keys = vault._keys
    assert vault.load(force=True) == 2
    assert vault._keys is not old_keys  # swap atómico, no mutación in-place
    assert vault.get_key(KID) == KEY


def test_default_vault_is_cached_singleton(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    fake = SimpleNamespace(key_count=lambda: 1)
    monkeypatch.setattr(flow_keys, "_default_vault", None)
    monkeypatch.setattr(flow_keys, "FlowKeyVault", lambda *a, **k: fake)
    assert flow_keys.get_default_vault() is fake
    assert flow_keys.get_default_vault() is fake


def test_vault_loads_from_vault_source_setting(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    payload = json.dumps(_vault_payload()).encode("utf-8")
    monkeypatch.setattr(flow_keys, "get_addon_setting", lambda key, default="": json.dumps(str(tmp_path / "v.json")) if key == "vault_source" else default)
    monkeypatch.setattr(flow_keys, "fetch_external_asset", lambda source, **kwargs: payload)
    vault = flow_keys.FlowKeyVault()
    assert _count(vault, "key_count") == 2


# ── Inyección W3C sin comentarios ClearKey ─────────────────────────────────

def test_inject_clearkey_adds_w3c_content_protection(tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    vault, _ = _vault(tmp_path)
    injected = vault.inject_clearkey_into_mpd(MPD_NO_DRM, f"{KID}:{KEY}")
    assert flow_keys.CLEARKEY_SYSTEM_ID in injected
    assert 'value="ClearKey"' in injected
    assert f'cenc:default_KID="{KID}"' in injected


@pytest.mark.parametrize("mpd", [MPD_NO_DRM, MPD_WITH_DRM, "<MPD><Period/></MPD>", "texto sin MPD"])
def test_inject_clearkey_never_writes_xml_comment(tmp_path, mpd):
    """Regla crítica del contrato: JAMÁS ``<!-- ClearKey: ... -->``."""
    vault, _ = _vault(tmp_path)
    injected = vault.inject_clearkey_into_mpd(mpd, f"{KID}:{KEY}")
    assert "<!--" not in injected
    assert "ClearKey:" not in injected
    assert KEY not in injected or mpd != MPD_NO_DRM  # la clave nunca va al MPD


def test_inject_clearkey_is_idempotent(tmp_path):
    vault, _ = _vault(tmp_path)
    once = vault.inject_clearkey_into_mpd(MPD_NO_DRM, f"{KID}:{KEY}")
    twice = vault.inject_clearkey_into_mpd(once, f"{KID}:{KEY}")
    assert twice == once


def test_inject_clearkey_ignores_invalid_hex_input(tmp_path):
    vault, _ = _vault(tmp_path)
    assert vault.inject_clearkey_into_mpd(MPD_NO_DRM, "bad-input") == MPD_NO_DRM
    assert vault.inject_clearkey_into_mpd(MPD_NO_DRM, "") == MPD_NO_DRM


def test_inject_clearkey_into_m3u_inserts_before_url(tmp_path):
    vault, _ = _vault(tmp_path)
    entry = '#EXTINF:-1 tvg-id="america-tv",América TV\nhttp://127.0.0.1:18080/kodi/live/america-tv.mpd'
    out = vault.inject_clearkey_into_m3u(entry, "america-tv")
    lines = out.splitlines()
    assert lines[-1].startswith("http://")
    assert any(line.startswith("#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|") for line in lines)


# ── import_vault_from_source ────────────────────────────────────────────────

def test_import_vault_writes_private_0600_file(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    payload = json.dumps(_vault_payload()).encode("utf-8")
    monkeypatch.setattr(flow_keys, "fetch_external_asset", lambda source, **kwargs: payload)
    count, path = flow_keys.import_vault_from_source("https://vault.example.invalid/v.json", tmp_path)
    assert count == 2
    assert path == tmp_path / "flow_keys_vault.json"
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert set(doc["keys"]) == {KID, KID2}


def test_import_vault_strips_bloat_and_bad_hex(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    payload = _vault_payload(
        http_cache={"https://cdn.example.invalid/a": "x" * 5000},
        key_history=[{"kid": KID, "key": KEY}] * 50,
    )
    payload["keys"]["bad-kid"] = {"key": KEY}
    payload["keys"].pop(KID2.upper(), None)
    payload["keys"][KID2] = {"key": "nope"}
    monkeypatch.setattr(flow_keys, "fetch_external_asset", lambda source, **kwargs: json.dumps(payload).encode("utf-8"))
    count, path = flow_keys.import_vault_from_source("/tmp/origen.json", tmp_path)
    assert count == 1
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert set(doc) == {"keys"}
    assert set(doc["keys"]) == {KID}


def test_import_vault_empty_writes_empty_schema(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    monkeypatch.setattr(flow_keys, "fetch_external_asset", lambda source, **kwargs: b'{"keys": {}}')
    count, path = flow_keys.import_vault_from_source("/tmp/vacio.json", tmp_path)
    assert count == 0
    assert json.loads(path.read_text(encoding="utf-8")) == {"keys": {}}


def test_fetch_external_asset_rejects_plain_http_for_secrets(tmp_path):
    utils = _m("resources.lib.utils")
    with pytest.raises(ValueError):
        utils.fetch_external_asset("http://vault.example.invalid/secret.json")


def test_fetch_external_asset_reads_local_file(tmp_path):
    utils = _m("resources.lib.utils")
    src = tmp_path / "asset.json"
    src.write_bytes(b'{"keys": {}}')
    assert utils.fetch_external_asset(str(src)) == b'{"keys": {}}'


# ── Ruta /kodi/clear/ ──────────────────────────────────────────────────────

def _plain_handler(monkeypatch, path):
    http_server = _m("resources.lib.http_server")
    cap = SimpleNamespace(status=None, headers={}, body=BytesIO())
    handler = object.__new__(http_server.FlowProxyHandler)
    handler.path = path
    handler.command = "GET"
    handler.headers = {"Host": "127.0.0.1:18080"}
    handler.server = SimpleNamespace(server_port=18080)
    handler.wfile = cap.body
    handler.send_response = lambda status, *a, **k: setattr(cap, "status", status)
    handler.send_header = lambda key, value: cap.headers.__setitem__(key, value)
    handler.end_headers = lambda: None
    handler.send_error = lambda code, *a, **k: setattr(cap, "status", code)
    handler._write_body = lambda data: cap.body.write(data) or True
    handler.resolver = SimpleNamespace(fetch_clear_manifest=lambda slug: (b"<MPD/>", "https://cdn.example.invalid/x.mpd"))
    handler.magma_resolver = None
    return handler, cap


def test_clear_route_returns_sanitized_manifest(monkeypatch):
    sanitized = b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><BaseURL>https://cdn.example.invalid/live/seg/</BaseURL></MPD>'
    handler, cap = _plain_handler(monkeypatch, "/kodi/clear/america-tv.mpd")
    handler.resolver.fetch_clear_manifest = lambda slug: (sanitized, "https://cdn.example.invalid/live/x.mpd")
    handler._handle_request()
    assert cap.status == 200
    body = cap.body.getvalue()
    assert b"ContentProtection" not in body
    assert b"https://cdn.example.invalid/live/seg/" in body


def test_clear_route_404_when_manifest_missing(monkeypatch):
    handler, cap = _plain_handler(monkeypatch, "/kodi/clear/no-existe.mpd")

    def _missing(slug):
        raise ValueError("Manifiesto clear no encontrado")

    handler.resolver.fetch_clear_manifest = _missing
    handler._handle_request()
    assert cap.status == 404


def test_clear_route_rejects_invalid_slug(monkeypatch):
    handler, cap = _plain_handler(monkeypatch, "/kodi/clear/bad:slug.mpd")
    handler._handle_request()
    assert cap.status == 400


def test_strip_content_protection_preserves_invalid_xml():
    flow_proxy = _m("resources.lib.flow_proxy")
    raw = b"<MPD"  # XML roto
    assert flow_proxy.strip_content_protection(raw, "https://cdn.example.invalid/x.mpd") == raw


def test_strip_content_protection_adds_absolute_baseurl():
    flow_proxy = _m("resources.lib.flow_proxy")
    raw = b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"><Period/></MPD>'
    out = flow_proxy.strip_content_protection(raw, "https://cdn.example.invalid/live/x.mpd")
    assert b"<BaseURL>https://cdn.example.invalid/live/</BaseURL>" in out


def test_vault_prefers_newer_last_verified_over_later_historical_backup(tmp_path):
    payload = {
        "keys": {
            KID: {
                "key": KEY,
                "channel_id": "ArtearHD",
                "name": "El Trece",
                "source": "flow_official_harvester",
                "last_verified": "2026-12-02T19:19:23+00:00",
            },
            KID2: {
                "key": KEY2,
                "channel_id": "ArtearHD",
                "name": "El Trece",
                "source": "historical_backup",
                "last_verified": "2026-09-29T18:23:48+00:00",
            },
        }
    }
    vault, _ = _vault(tmp_path, payload)
    assert vault.get_clearkey_hex("el-trece") == f"{KID}:{KEY}"
    assert vault.get_clearkey_hex("ArtearHD") == f"{KID}:{KEY}"


def test_vault_channel_id_disambiguates_espn_and_espn2(tmp_path):
    payload = {
        "keys": {
            KID: {
                "key": KEY,
                "channel_id": "ESPN2HD",
                "name": "ESPN 2",
            },
            KID2: {
                "key": KEY2,
                "channel_id": "ESPN2_Arg",
                "name": "ESPN 2 Argentina",
            },
        }
    }
    vault, _ = _vault(tmp_path, payload)
    assert (
        vault.get_clearkey_hex_for_channel(
            "espn",
            seed_rel="live/c3eds/ESPN2HD/SA_Live_dash_cenc/ESPN2HD.mpd",
            canonical_name="ESPN",
        )
        == f"{KID}:{KEY}"
    )
    assert (
        vault.get_clearkey_hex_for_channel(
            "espn-2",
            seed_rel="live/c3eds/ESPN2_Arg/SA_Live_dash_cenc/ESPN2_Arg.mpd",
            canonical_name="ESPN 2",
        )
        == f"{KID2}:{KEY2}"
    )


def test_vault_indexes_hyphenated_slugs_from_names(tmp_path):
    payload = {
        "keys": {
            KID: {
                "key": KEY,
                "channel_id": "ArtearHD",
                "name": "El Trece",
            },
            KID2: {
                "key": KEY2,
                "channel_id": "Fox_Sports_Premiun_HD",
                "name": "ESPN Premium",
            },
        }
    }
    vault, _ = _vault(tmp_path, payload)
    assert vault.get_clearkey_hex("el-trece") == f"{KID}:{KEY}"
    assert vault.get_clearkey_hex("espn-premium") == f"{KID2}:{KEY2}"


def test_import_vault_preserves_channel_metadata_and_strips_clearkey_hex(monkeypatch, tmp_path):
    flow_keys = _m("resources.lib.flow_keys")
    payload = {
        "keys": {
            KID: {
                "key": KEY,
                "channel_id": "ArtearHD",
                "name": "El Trece",
                "aliases": ["el-trece", "canal-13"],
                "source": "flow_official_harvester",
                "first_seen": "2026-10-01T00:00:00+00:00",
                "last_verified": "2026-12-02T19:19:23+00:00",
                "clearkey_hex": f"{KID}:{KEY}",
                "http_cache": {"https://cdn.example.invalid/x.mpd": "cached"},
                "key_history": [{"kid": KID, "key": KEY}],
                "extra_unknown": "should-be-dropped",
            }
        },
        "http_cache": {"https://cdn.example.invalid/top.mpd": "cached"},
        "key_history": [{"kid": KID, "key": KEY}],
        "unknown_top": "dropped",
    }
    monkeypatch.setattr(
        flow_keys,
        "fetch_external_asset",
        lambda source, **kwargs: json.dumps(payload).encode("utf-8"),
    )
    count, path = flow_keys.import_vault_from_source("https://vault.example.invalid/v.json", tmp_path)
    assert count == 1
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert set(doc) == {"keys"}
    entry = doc["keys"][KID]
    assert entry == {
        "key": KEY,
        "channel_id": "ArtearHD",
        "name": "El Trece",
        "aliases": ["el-trece", "canal-13"],
        "source": "flow_official_harvester",
        "first_seen": "2026-10-01T00:00:00+00:00",
        "last_verified": "2026-12-02T19:19:23+00:00",
    }
    assert "clearkey_hex" not in entry
    assert "http_cache" not in entry
    assert "key_history" not in entry
    assert "extra_unknown" not in entry
