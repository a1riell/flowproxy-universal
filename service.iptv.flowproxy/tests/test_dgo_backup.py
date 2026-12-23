"""Comprehensive offline tests for opt-in [20] DGO BACKUP (v2.1.0)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from unittest.mock import patch
import xml.etree.ElementTree as ET

import pytest

ADDON_DIR = Path(__file__).resolve().parent.parent
if str(ADDON_DIR) not in sys.path:
    sys.path.insert(0, str(ADDON_DIR))

from resources.lib import dgo_resolver, http_server, prewarm_store, snapshot_sync


def _make_fake_jwt(claims: dict) -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{h}.{p}.sig"


def _xor_encode(raw: bytes, key: str) -> bytes:
    kb = hashlib.sha256(key.encode("utf-8")).digest()
    xored = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw))
    return base64.b64encode(xored)


def _build_wv_pssh_b64(kid_hex: str) -> str:
    # Widevine protobuf field 2 (key_id): tag=0x12, len=16, 16-byte KID
    kid_bytes = bytes.fromhex(kid_hex)
    proto = bytes([0x12, 16]) + kid_bytes
    wv_sys = bytes.fromhex(dgo_resolver.WIDEVINE_SYSTEM_ID)
    total_len = 4 + 4 + 4 + 16 + 4 + len(proto)
    box = struct.pack(">I", total_len) + b"pssh" + b"\x00\x00\x00\x00" + wv_sys + struct.pack(">I", len(proto)) + proto
    return base64.b64encode(box).decode("ascii")


def _b64url_nopad(hex_str: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(hex_str)).decode("ascii").rstrip("=")


class _FakeHttpPool:
    def __init__(self, handler):
        self._handler = handler
        self.calls = []

    def request(self, method, url, *, headers=None, body=None, data=None, timeout=10.0, **kwargs):
        payload = body if body is not None else data
        self.calls.append((method, url, dict(headers or {}), payload))
        return self._handler(method, url, headers or {}, payload)

    def close(self):
        pass


class _FakeResp:
    def __init__(self, status: int, body: bytes, headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}


# ── 1. Catalog integrity ───────────────────────────────────────────────────


def test_dgo_channels_catalog_valid_and_clean():
    cat_path = ADDON_DIR / "resources" / "lib" / "dgo_channels.json"
    assert cat_path.is_file()
    raw = cat_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert isinstance(data, dict)
    assert len(data) >= 90
    dash = sum(1 for v in data.values() if v.get("manifest_type") == "dash")
    hls = sum(1 for v in data.values() if v.get("manifest_type") == "hls")
    assert dash >= 80
    assert hls >= 10
    for slug, meta in data.items():
        assert meta.get("channel_id"), f"Missing channel_id for {slug}"
        assert meta.get("name"), f"Missing name for {slug}"
    assert "refresh_token" not in raw
    assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", raw)


# ── 2. snapshot_sync DGO session + ClearKey vault ──────────────────────────


def test_sync_dgo_session_snapshot_plain_xor_rejects_refresh_token_and_downgrade(tmp_path):
    now = int(time.time())
    id_tok_v1 = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 36000})
    id_tok_v2 = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 72000})

    # 1) Reject payload containing refresh_token (fail-closed)
    bad_file = tmp_path / "bad_session.json"
    bad_file.write_text(
        json.dumps({"id_token": id_tok_v1, "device_id": "kodi-1", "exp": now + 36000, "refresh_token": "leak"}),
        encoding="utf-8",
    )
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(bad_file)) is False
    assert not (tmp_path / "dgo_session.json").exists()

    # 2) Reject payload with oauth_basic_auth or profile_token (defense-in-depth)
    bad_oauth = tmp_path / "bad_oauth.json"
    bad_oauth.write_text(
        json.dumps({"id_token": id_tok_v1, "device_id": "kodi-1", "exp": now + 36000, "oauth_basic_auth": "Basic x"}),
        encoding="utf-8",
    )
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(bad_oauth)) is False

    bad_profile = tmp_path / "bad_profile.json"
    bad_profile.write_text(
        json.dumps({"id_token": id_tok_v1, "device_id": "kodi-1", "exp": now + 36000, "profile_token": "priv"}),
        encoding="utf-8",
    )
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(bad_profile)) is False

    bad_api = tmp_path / "bad_api.json"
    bad_api.write_text(
        json.dumps({"id_token": id_tok_v1, "device_id": "kodi-1", "exp": now + 36000, "oauth_api_key": "k"}),
        encoding="utf-8",
    )
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(bad_api)) is False

    bad_pass = tmp_path / "bad_pass.json"
    bad_pass.write_text(
        json.dumps({"id_token": id_tok_v1, "device_id": "kodi-1", "exp": now + 36000, "password": "p"}),
        encoding="utf-8",
    )
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(bad_pass)) is False
    assert not (tmp_path / "dgo_session.json").exists()

    # 3) Accept plain JSON public snapshot (gen 1)
    good_v1 = {
        "id_token": id_tok_v1,
        "device_id": "kodi-test1234",
        "exp": now + 36000,
        "expires_at": now + 36000,
        "token_generation": 1,
        "captured_at": now - 100,
    }
    plain_v1 = tmp_path / "dgo_session_plain.json"
    plain_v1.write_text(json.dumps(good_v1), encoding="utf-8")
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(plain_v1)) is True
    assert json.loads((tmp_path / "dgo_session.json").read_text(encoding="utf-8"))["token_generation"] == 1

    # 4) Accept valid XOR-SHA256 .dat public snapshot (upgrade gen 1 -> gen 2)
    good_v2 = dict(good_v1, id_token=id_tok_v2, exp=now + 72000, expires_at=now + 72000,
                   token_generation=2, captured_at=now)
    dat_v2 = tmp_path / "dgo_session_public.dat"
    dat_v2.write_bytes(_xor_encode(json.dumps(good_v2).encode("utf-8"), "unit-test-xor-key"))
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(dat_v2), dat_key="unit-test-xor-key") is True
    saved = json.loads((tmp_path / "dgo_session.json").read_text(encoding="utf-8"))
    assert saved["token_generation"] == 2
    assert "refresh_token" not in saved

    # 5) Anti-downgrade rejects older generation (gen 1 < gen 2) when exp is not strictly newer
    src_v1 = tmp_path / "v1.json"
    src_v1.write_text(json.dumps(good_v1), encoding="utf-8")
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(src_v1)) is False
    assert json.loads((tmp_path / "dgo_session.json").read_text(encoding="utf-8"))["token_generation"] == 2
    if os.name != "nt":
        assert (tmp_path / "dgo_session.json").stat().st_mode & 0o777 == 0o600

    # 6) Re-enroll: gen resets (r_gen=1 < l_gen=2) but r_exp > l_exp + 300 -> MUST accept
    id_tok_reenroll = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 80000})
    reenroll_doc = dict(
        good_v1,
        id_token=id_tok_reenroll,
        exp=now + 80000,
        expires_at=now + 80000,
        token_generation=1,
        captured_at=now + 10,
    )
    reenroll_src = tmp_path / "reenroll.json"
    reenroll_src.write_text(json.dumps(reenroll_doc), encoding="utf-8")
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(reenroll_src)) is True
    saved_re = json.loads((tmp_path / "dgo_session.json").read_text(encoding="utf-8"))
    assert saved_re["id_token"] == id_tok_reenroll
    assert saved_re["token_generation"] == 1

    # 7) Lower generation with <= 300s exp delta is still rejected
    small_delta_doc = dict(
        reenroll_doc,
        id_token=_make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 80200}),
        exp=now + 80200,
        expires_at=now + 80200,
        token_generation=0,
    )
    small_src = tmp_path / "small_delta.json"
    small_src.write_text(json.dumps(small_delta_doc), encoding="utf-8")
    assert snapshot_sync.sync_dgo_session_snapshot(tmp_path, str(small_src)) is False


def test_sync_dgo_keys_vault_plain_xor_and_rejects_tokens(tmp_path):
    kid_hex = "ab" * 16
    key_hex = "cd" * 16

    bad = tmp_path / "bad_vault.json"
    bad.write_text(json.dumps({"refresh_token": "no", "keys": {kid_hex: {"key": key_hex}}}), encoding="utf-8")
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, str(bad)) is False

    bad_id = tmp_path / "bad_id_vault.json"
    bad_id.write_text(json.dumps({"id_token": "no", "keys": {kid_hex: {"key": key_hex}}}), encoding="utf-8")
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, str(bad_id)) is False

    # Plain JSON vault accepted first (older updated_at)
    plain_vault = {
        "version": 1,
        "updated_at": "2026-12-05T10:00:00Z",
        "keys": {kid_hex: {"key": key_hex, "slug": "tyc-sports"}},
    }
    plain_file = tmp_path / "vault_plain.json"
    plain_file.write_text(json.dumps(plain_vault), encoding="utf-8")
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, str(plain_file)) is True
    if os.name != "nt":
        assert (tmp_path / "dgo_keys_vault.json").stat().st_mode & 0o777 == 0o600

    # XOR-SHA256 .dat vault with newer updated_at upgrades the plain snapshot
    vault_doc = {
        "version": 1,
        "updated_at": "2026-12-05T20:00:00Z",
        "keys": {kid_hex: {"key": key_hex, "slug": "tyc-sports"}},
    }
    dat_file = tmp_path / "dgo_keys_vault.dat"
    dat_file.write_bytes(_xor_encode(json.dumps(vault_doc).encode("utf-8"), "vault-xor-key"))
    assert snapshot_sync.sync_dgo_keys_vault(tmp_path, str(dat_file), dat_key="vault-xor-key") is True
    saved = json.loads((tmp_path / "dgo_keys_vault.json").read_text(encoding="utf-8"))
    assert saved["updated_at"] == "2026-12-05T20:00:00Z"
    assert saved["keys"][kid_hex]["slug"] == "tyc-sports"


# ── 3. MPD parsing, PSSH extraction, rewriting, and W3C ClearKey JSON ──────


def test_extract_kids_from_mpd_default_kid_and_pssh():
    kid1 = "11223344556677889900aabbccddeeff"
    kid2 = "ffeeddccbbaa00998877665544332211"
    pssh_b64 = _build_wv_pssh_b64(kid2)
    mpd = (
        f'<?xml version="1.0"?>'
        f'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013">'
        f'<Period id="1"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="11223344-5566-7788-9900-aabbccddeeff"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed">'
        f'<cenc:pssh>{pssh_b64}</cenc:pssh></ContentProtection>'
        f'</AdaptationSet></Period></MPD>'
    ).encode("utf-8")
    kids = dgo_resolver.extract_kids_from_mpd(mpd)
    assert kids == [kid1, kid2]


def test_rewrite_dgo_mpd_clearkey_and_hdnts_propagation():
    kid = "11223344556677889900aabbccddeeff"
    mpd = (
        b'<?xml version="1.0"?>'
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="dynamic" minBufferTime="PT2S">'
        b'<Location>https://cdn.example.invalid/old.mpd</Location>'
        b'<Period id="p1">'
        b'<AdaptationSet mimeType="video/mp4">'
        b'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc"/>'
        b'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        b'<ContentProtection schemeIdUri="urn:uuid:9a04f079-9840-4286-ab92-e65be0885f95"/>'
        b'<SegmentTemplate media="seg_$Time$.m4s" initialization="init.mp4"/>'
        b'<Representation id="v1" bandwidth="2000000"/>'
        b'</AdaptationSet></Period></MPD>'
    )
    out = dgo_resolver.rewrite_dgo_mpd(
        mpd,
        "https://cdn.example.invalid/live/ch1/manifest.mpd?hdnts=exp=9999999999~hmac=abc&da=0",
        clearkey_default_kid=kid,
    )
    text = out.decode("utf-8")
    assert "<Location" not in text
    assert "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" not in text
    assert "9a04f079-9840-4286-ab92-e65be0885f95" not in text
    assert dgo_resolver.CLEARKEY_SCHEME_ID in text
    assert "hdnts=" in text and "9999999999" in text
    assert "da=0" in text
    assert "$Time$" in text
    assert 'suggestedPresentationDelay="PT12S"' in text


def test_rewrite_dgo_mpd_prunes_stale_periods():
    """Dynamic multi-period MPD: stale periods are pruned, live window kept."""
    mpd = (
        '<?xml version="1.0"?>'
        '<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="dynamic" '
        'availabilityStartTime="2026-12-05T00:00:00Z" publishTime="2026-12-05T01:00:00Z">'
        '<Period id="old" start="PT0S" duration="PT600S"><AdaptationSet mimeType="video/mp4">'
        '<Representation id="v0" bandwidth="1000000"/></AdaptationSet></Period>'
        '<Period id="live1" start="PT3560S" duration="PT20S"><AdaptationSet mimeType="video/mp4">'
        '<Representation id="v1" bandwidth="2000000"/></AdaptationSet></Period>'
        '<Period id="live2" start="PT3580S"><AdaptationSet mimeType="video/mp4">'
        '<Representation id="v2" bandwidth="3000000"/></AdaptationSet></Period>'
        '</MPD>'
    ).encode("utf-8")
    out = dgo_resolver.rewrite_dgo_mpd(
        mpd, "https://cdn.example.invalid/live/x/manifest.mpd?hdnts=exp=9999999999"
    ).decode("utf-8")
    assert 'id="old"' not in out
    assert 'id="live1"' in out
    assert 'id="live2"' in out


def test_build_clearkey_w3c_response_200_503_400():
    kid_hex = "0123456789abcdef0123456789abcdef"
    key_hex = "fedcba9876543210fedcba9876543210"
    kid_b64 = _b64url_nopad(kid_hex)
    key_b64 = _b64url_nopad(key_hex)

    # Valid W3C request (also with optional '=' padding)
    req_body = json.dumps({"kids": [kid_b64 + "=="], "type": "temporary"}).encode("utf-8")
    status, body = dgo_resolver.build_clearkey_w3c_response(req_body, {kid_hex: key_hex})
    assert status == 200
    parsed = json.loads(body.decode("utf-8"))
    assert parsed["type"] == "temporary"
    assert parsed["keys"] == [{"kty": "oct", "kid": kid_b64, "k": key_b64}]
    assert "=" not in parsed["keys"][0]["kid"]
    assert "=" not in parsed["keys"][0]["k"]

    # Missing KID -> 503 fail-closed
    missing_req = json.dumps({"kids": [_b64url_nopad("ff" * 16)], "type": "temporary"}).encode("utf-8")
    st_503, _ = dgo_resolver.build_clearkey_w3c_response(missing_req, {kid_hex: key_hex})
    assert st_503 == 503

    # Malformed JSON -> 400
    st_400, _ = dgo_resolver.build_clearkey_w3c_response(b"not-json", {kid_hex: key_hex})
    assert st_400 == 400


# ── 4. DgoResolver roles (snapshot_reader vs device_owner) + license proxy ─


def test_dgo_resolver_snapshot_reader_never_refreshes_and_rejects_private_key(tmp_path):
    now = int(time.time())
    # If snapshot file was tampered with refresh_token, _load_session rejects it
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_fake_jwt({"exp": now + 3600}), "device_id": "d1", "refresh_token": "forbidden"}),
        encoding="utf-8",
    )
    pool = _FakeHttpPool(lambda *a: _FakeResp(500, b"should_not_call"))
    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=pool)
    assert res.get_role() == "snapshot_reader"
    assert res.renew_device_session(force=True) is False
    assert pool.calls == []
    st = res.get_status()
    assert st["role"] == "snapshot_reader"
    assert st["session_valid"] is False


def test_dgo_resolver_device_owner_renews_and_trips_circuit_on_401(tmp_path):
    now = int(time.time())
    old_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 100})
    new_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 172800})
    creds_path = tmp_path / "dgo_device_credentials.json"
    creds_path.write_text(
        json.dumps({
            "id_token": old_tok,
            "refresh_token": "rt-old",
            "device_id": "kodi-stick2-aabb",
            "oauth_basic_auth": "Basic fake_local_only",
            "oauth_api_key": "fake_key_local_only",
        }),
        encoding="utf-8",
    )

    mode = {"code": 200}

    def _handler(method, url, headers, data):
        assert url == dgo_resolver.TBX_TOKEN_ENDPOINT
        assert headers.get("Authorization") == "Basic fake_local_only"
        assert headers.get("x-api-key") == "fake_key_local_only"
        if mode["code"] == 200:
            return _FakeResp(200, json.dumps({"id_token": new_tok, "refresh_token": "rt-new"}).encode("utf-8"))
        return _FakeResp(mode["code"], b'{"error":"revoked"}')

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))
    assert res.get_role() == "device_owner"
    assert res.renew_device_session(force=True) is True
    updated = json.loads(creds_path.read_text(encoding="utf-8"))
    assert updated["refresh_token"] == "rt-new"
    # Rotación atómica reescribe credenciales locales con permisos 0600
    if os.name != "nt":
        assert creds_path.stat().st_mode & 0o777 == 0o600

    # Now simulate HTTP 401 -> trips reauth_required circuit!
    mode["code"] = 401
    assert res.renew_device_session(force=True) is False
    st = res.get_status()
    assert st["reauth_required"] is True
    assert st["circuit_open"] is True
    assert (tmp_path / "dgo_circuit.json").is_file()


def test_dgo_resolver_device_owner_429_backoff_blocks_renew(tmp_path):
    """HTTP 429 -> backoff transitorio (no reauth); sin force no se reintenta."""
    now = int(time.time())
    creds_path = tmp_path / "dgo_device_credentials.json"
    creds_path.write_text(
        json.dumps({
            "id_token": _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 100}),
            "refresh_token": "rt-old",
            "device_id": "kodi-stick2-aabb",
            "oauth_basic_auth": "Basic fake_local_only",
            "oauth_api_key": "fake_key_local_only",
        }),
        encoding="utf-8",
    )
    calls = {"n": 0}

    def _handler(method, url, headers, data):
        calls["n"] += 1
        return _FakeResp(429, b'{"error":"rate_limited"}', {"Retry-After": "120"})

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))
    assert res.renew_device_session(force=True) is False
    assert calls["n"] == 1

    circuit = json.loads((tmp_path / "dgo_circuit.json").read_text(encoding="utf-8"))
    assert circuit.get("reauth_required") is False
    assert float(circuit.get("retry_after") or 0.0) > time.time()

    # Backoff activo: sin force no se hace ninguna llamada nueva
    assert res.renew_device_session(force=False) is False
    assert calls["n"] == 1

    st = res.get_status()
    assert st["reauth_required"] is False
    assert st["circuit_open"] is True
    assert "429" in st["circuit_reason"]


def test_dgo_resolver_device_owner_proactive_renew_24h_margin(tmp_path):
    """Renovación proactiva a las 24 h (86400 s), no espera a las últimas 2 h."""
    now = int(time.time())
    creds_path = tmp_path / "dgo_device_credentials.json"

    # > 24 h restantes (30 h) -> no-op cuando force=False
    far_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 30 * 3600})
    creds_path.write_text(
        json.dumps({
            "id_token": far_tok,
            "refresh_token": "rt-far",
            "device_id": "kodi-stick2-aabb",
            "oauth_basic_auth": "Basic fake_local_only",
            "oauth_api_key": "fake_key_local_only",
        }),
        encoding="utf-8",
    )
    calls = {"n": 0}
    new_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 48 * 3600})

    def _handler(method, url, headers, data):
        calls["n"] += 1
        return _FakeResp(200, json.dumps({"id_token": new_tok, "refresh_token": "rt-new"}).encode("utf-8"))

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))
    assert res.renew_device_session(force=False) is False
    assert calls["n"] == 0

    # < 24 h restantes (20 h) en token de 48 h (con iat) -> debe renovar proactivamente
    near_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "iat": now - 28 * 3600, "exp": now + 20 * 3600})
    creds_path.write_text(
        json.dumps({
            "id_token": near_tok,
            "refresh_token": "rt-near",
            "device_id": "kodi-stick2-aabb",
            "oauth_basic_auth": "Basic fake_local_only",
            "oauth_api_key": "fake_key_local_only",
        }),
        encoding="utf-8",
    )
    assert res.renew_device_session(force=False) is True
    assert calls["n"] == 1
    assert json.loads(creds_path.read_text(encoding="utf-8"))["refresh_token"] == "rt-new"


def test_dgo_resolver_proportional_margin_and_no_rtc_circuit_cleanup(tmp_path, monkeypatch):
    now = int(time.time())
    creds_path = tmp_path / "dgo_device_credentials.json"
    calls = {"n": 0}
    fresh_tok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "iat": now, "exp": now + 48 * 3600})

    def _handler(method, url, headers, data):
        calls["n"] += 1
        return _FakeResp(200, json.dumps({"id_token": fresh_tok, "refresh_token": "rt-fresh"}).encode("utf-8"))

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))

    # 1) 12h TTL token with 10h remaining -> margin=6h -> NO renewal loop
    short_ok = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "iat": now - 2 * 3600, "exp": now + 10 * 3600})
    creds_path.write_text(json.dumps({
        "id_token": short_ok, "refresh_token": "rt-1", "device_id": "d1",
        "oauth_basic_auth": "Basic x", "oauth_api_key": "k",
    }), encoding="utf-8")
    assert res.renew_device_session(force=False) is False
    assert calls["n"] == 0

    # 2) 12h TTL token with 5h remaining (< 6h margin) -> renews
    short_due = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "iat": now - 7 * 3600, "exp": now + 5 * 3600})
    creds_path.write_text(json.dumps({
        "id_token": short_due, "refresh_token": "rt-2", "device_id": "d1",
        "oauth_basic_auth": "Basic x", "oauth_api_key": "k",
    }), encoding="utf-8")
    assert res.renew_device_session(force=False) is True
    assert calls["n"] == 1

    # 3) Missing iat with <= 24h left (20h) uses 7200s margin -> NO renewal loop
    no_iat_20h = _make_fake_jwt({"iss": "https://dtv-oidc.tbxapis.com", "exp": now + 20 * 3600})
    creds_path.write_text(json.dumps({
        "id_token": no_iat_20h, "refresh_token": "rt-3", "device_id": "d1",
        "oauth_basic_auth": "Basic x", "oauth_api_key": "k",
    }), encoding="utf-8")
    assert res.renew_device_session(force=False) is False
    assert calls["n"] == 1

    # 4) Stale transient circuit when device boots in 1970 (until - now > 3600) is ignored & cleared
    circuit_path = tmp_path / dgo_resolver.DGO_CIRCUIT_FILENAME
    circuit_path.write_text(json.dumps({"reauth_required": False, "retry_after": 1_800_000_000.0}), encoding="utf-8")
    monkeypatch.setattr(dgo_resolver.time, "time", lambda: 120.0)
    assert res._circuit_state() == (False, False)
    assert not circuit_path.exists()

    # reauth_required=True is still respected even on clock skew
    circuit_path.write_text(json.dumps({"reauth_required": True, "retry_after": 1_800_000_000.0}), encoding="utf-8")
    assert res._circuit_state() == (True, True)


def test_handle_license_request_clearkey_and_widevine_fallback_gate(tmp_path):
    now = int(time.time())
    kid_hex = "11" * 16
    key_hex = "22" * 16
    (tmp_path / "dgo_keys_vault.json").write_text(
        json.dumps({"version": 1, "keys": {kid_hex: {"key": key_hex, "slug": "tyc-sports"}}}),
        encoding="utf-8",
    )
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_fake_jwt({"exp": now + 7200}), "device_id": "kodi-1", "exp": now + 7200}),
        encoding="utf-8",
    )

    def _handler(method, url, headers, data):
        if "authorizer" in url:
            return _FakeResp(
                200,
                json.dumps({
                    "manifest": {"dash": {"primary": "https://cdn.example.invalid/live.mpd?hdnts=exp=9999999999"}},
                    "drmId": "Live_1240",
                    "authorization": _make_fake_jwt({"exp": now + 3600}),
                }).encode("utf-8"),
            )
        if "cpix.tbxdrm.com" in url:
            return _FakeResp(200, b"\x08\x01FAKE_WV_LICENSE")
        return _FakeResp(404, b"")

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))

    # ClearKey W3C JSON -> 200
    ck_body = json.dumps({"kids": [_b64url_nopad(kid_hex)], "type": "temporary"}).encode("utf-8")
    st, body, hdrs = res.handle_license_request("tyc-sports", ck_body, widevine_fallback=False)
    assert st == 200
    assert hdrs.get("Cache-Control") == "no-store"
    assert json.loads(body)["keys"][0]["k"] == _b64url_nopad(key_hex)

    # KID ausente de la bóveda -> 503 fail-closed
    miss_req = json.dumps({"kids": [_b64url_nopad("ee" * 16)], "type": "temporary"}).encode("utf-8")
    st_503, body_503, _ = res.handle_license_request("tyc-sports", miss_req, widevine_fallback=False)
    assert st_503 == 503
    assert json.loads(body_503)["error"] == "clearkey_not_available"

    # Binary Widevine blocked when fallback disabled -> 403
    st_wv_off, _, _ = res.handle_license_request("tyc-sports", b"\x08\x04CHALLENGE", widevine_fallback=False)
    assert st_wv_off == 403

    # Binary Widevine proxied when fallback enabled -> 200
    st_wv_on, wv_resp, _ = res.handle_license_request("tyc-sports", b"\x08\x04CHALLENGE", widevine_fallback=True)
    assert st_wv_on == 200
    assert wv_resp == b"\x08\x01FAKE_WV_LICENSE"


# ── 5. Opt-in lazy-load + HTTP endpoints + M3U + prewarm_store safety ──────


def test_http_server_dgo_disabled_zero_imports_and_m3u_clean():
    from resources.lib import utils as fp_utils
    http_server.FlowProxyHandler.close_dgo_resolver()
    with patch.object(fp_utils, "get_addon_setting", side_effect=lambda k, d="": "false" if k == "enable_dgo_backup" else d):
        assert http_server.FlowProxyHandler.get_dgo_resolver() is None
        assert http_server.FlowProxyHandler.dgo_resolver is None

        # /playlist.m3u construido con el resolver ausente (misma ruta que
        # _serve_m3u cuando get_dgo_resolver() es None) nunca emite el grupo DGO
        body, _etag = http_server.FlowProxyHandler._build_m3u_payload(
            base_url="http://127.0.0.1:18080",
            mappings={
                "espn-premium": {
                    "canonical_name": "ESPN Premium",
                    "group_title": "[03] DEPORTES",
                    "manifest_type": "mpd",
                    "tvg_id": "ESPN Premium.ar",
                }
            },
            vault=type("_V", (), {"get_kodiprop": lambda self, s: ""})(),
            epg_ids={},
        )
        assert b"[20] DGO BACKUP" not in body
        assert b"/dgo/" not in body


def test_m3u_dgo_backup_uses_isa21_drm_legacy_url_and_passes_prewarm_safe(tmp_path):
    dgo_channels = {
        "tyc-sports": {
            "channel_id": "CH0100000000036",
            "drm_id": "Live_1240",
            "name": "TyC Sports",
            "manifest_type": "dash",
            "enabled": True,
            "flow_slug": "tyc-sports",
            "tvg_id": "TyC Sports.ar",
        },
        "hbo": {
            "channel_id": "CH0100000000017",
            "drm_id": "Live_1140",
            "name": "HBO",
            "manifest_type": "dash",
            "enabled": True,
            "flow_slug": "hbo",
            "tvg_id": "HBO HD.uy",
        },
        "tastemade": {
            "channel_id": "CH0100000001064",
            "drm_id": "Live_FAST10",
            "name": "Tastemade",
            "manifest_type": "hls",
            "enabled": True,
            "tvg_id": "Tastemade.ar",
            "drm": False,
        },
    }
    flow_mappings = {
        "espn-premium": {
            "canonical_name": "ESPN Premium",
            "group_title": "[03] DEPORTES",
            "manifest_type": "mpd",
            "tvg_id": "ESPN Premium.ar",
        }
    }
    epg_ids = {"tyc-sports": "TyC Sports.ar", "hbo": "HBO HD.uy"}
    body, _etag = http_server.FlowProxyHandler._build_m3u_payload(
        base_url="http://127.0.0.1:18080",
        mappings=flow_mappings,
        vault=type("_V", (), {"get_kodiprop": lambda self, s: ""})(),
        epg_ids=epg_ids,
        local_logos_only=True,
        cached_logo_files={"tyc-sports.img"},
        dgo_channels=dgo_channels,
        dgo_widevine_fallback=True,
        dgo_clearkey_check=lambda s: s == "tyc-sports",
    )
    text = body.decode("utf-8")
    assert 'group-title="[20] DGO BACKUP"' in text
    # Flow + all 3 DGO variants (ClearKey DASH, Widevine DASH, FAST HLS) must enforce manual-osd ALWAYS
    assert text.count("#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd") == 4
    # TyC Sports: ClearKey HTTP via drm_legacy (exact ISA 21.5 contract, ZERO kid:key!)
    assert "#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|http://127.0.0.1:18080/dgo/license/tyc-sports" in text
    assert 'tvg-logo="http://127.0.0.1:18080/logo/tyc-sports"' in text
    assert "http://127.0.0.1:18080/dgo/live/tyc-sports.mpd" in text
    # HBO (not in ClearKey vault + fallback=True): Widevine proxy URL
    assert "#KODIPROP:inputstream.adaptive.license_type=com.widevine.alpha" in text
    assert "http://127.0.0.1:18080/dgo/license/hbo|Content-Type=application/octet-stream|R{SSM}|" in text
    assert "http://127.0.0.1:18080/dgo/live/hbo.mpd?drm=widevine" in text
    # Tastemade: FAST HLS direct
    assert "http://127.0.0.1:18080/dgo/live/tastemade.m3u8" in text
    # ZERO kid:key literals en toda la playlist (ClearKey via drm_legacy local)
    assert not re.search(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", text)
    # Reutilización de tvg-id (EPG Flow) y logo (flow_slug) en la entrada DGO
    tyc_flow_tvg = epg_ids[dgo_channels["tyc-sports"]["flow_slug"]]
    assert f'tvg-id="{tyc_flow_tvg}"' in text
    assert f'/logo/{dgo_channels["tyc-sports"]["flow_slug"]}' in text
    # Must pass prewarm_store._playlist_safe cleanly (no secrets, allowlisted license URLs)!
    assert prewarm_store._playlist_safe(body) is True


def test_configure_live_inputstream_enforces_manual_osd_uniformly():
    from resources.lib.kodi_views import configure_live_inputstream

    class _FakeItem:
        def __init__(self):
            self.props = {}

        def setProperty(self, k, v):
            self.props[k] = v

    flow_item = _FakeItem()
    configure_live_inputstream(flow_item, manifest_kind="mpd", drm_legacy="org.w3.clearkey|abcd")
    assert flow_item.props["inputstream.adaptive.stream_selection_type"] == "manual-osd"

    disney_item = _FakeItem()
    configure_live_inputstream(disney_item, manifest_kind="hls", max_bandwidth=9000000, max_resolution="1080p")
    assert disney_item.props["inputstream.adaptive.stream_selection_type"] == "manual-osd"


def test_dgo_get_manifest_prunes_old_period_before_kid_check_and_allows_clear_period(tmp_path):
    now = int(time.time())
    live_kid = "11223344556677889900aabbccddeeff"
    live_kid_b = "abcdef0123456789abcdef0123456789"
    stale_kid = "deadbeefdeadbeefdeadbeefdeadbeef"
    (tmp_path / "dgo_keys_vault.json").write_text(
        json.dumps({
            "version": 1,
            "keys": {
                live_kid: {"key": "22" * 16, "slug": "cartoon-network"},
                live_kid_b: {"key": "33" * 16, "slug": "cartoon-network"},
            },
        }),
        encoding="utf-8",
    )
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_fake_jwt({"exp": now + 7200}), "device_id": "kodi-1", "exp": now + 7200}),
        encoding="utf-8",
    )

    state = {"mpd": b""}

    def _handler(method, url, headers, data):
        if "authorizer" in url:
            return _FakeResp(
                200,
                json.dumps({
                    "manifest": {"dash": {"primary": "https://cdn.example.invalid/live/cn/manifest.mpd?hdnts=exp=9999999999"}},
                    "drmId": "Live_CN",
                }).encode("utf-8"),
            )
        return _FakeResp(200, state["mpd"])

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))

    # 1) Multi-period dynamic MPD: old pruned period has unknown KID, active live period has known KID -> MUST SUCCEED
    state["mpd"] = (
        f'<?xml version="1.0"?>'
        f'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="dynamic" '
        f'availabilityStartTime="2026-12-05T00:00:00Z" publishTime="2026-12-05T01:00:00Z">'
        f'<Period id="old" start="PT0S" duration="PT600S"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="{stale_kid}"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        f'</AdaptationSet></Period>'
        f'<Period id="live1" start="PT3560S" duration="PT20S"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="{live_kid}"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        f'</AdaptationSet></Period>'
        f'<Period id="live2" start="PT3580S"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="{live_kid_b}"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        f'</AdaptationSet></Period>'
        f'</MPD>'
    ).encode("utf-8")
    mpd_out = res.get_manifest("cartoon-network", prefer_clearkey=True).decode("utf-8")
    assert stale_kid not in mpd_out
    assert live_kid in mpd_out
    assert live_kid_b in mpd_out
    assert mpd_out.count(dgo_resolver.CLEARKEY_SCHEME_ID) == 2

    # 2) Unencrypted / clear live MPD (e.g. clear ad period) -> MUST SUCCEED cleanly
    res._manifest_cache.clear()
    state["mpd"] = (
        b'<?xml version="1.0"?>'
        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic">'
        b'<Period id="ad"><AdaptationSet mimeType="video/mp4">'
        b'<SegmentTemplate media="seg_$Number$.m4s" initialization="init.mp4"/>'
        b'<Representation id="v1" bandwidth="2000000"/>'
        b'</AdaptationSet></Period></MPD>'
    )
    clear_out = res.get_manifest("cartoon-network", prefer_clearkey=True).decode("utf-8")
    assert dgo_resolver.CLEARKEY_SCHEME_ID not in clear_out
    assert "hdnts=" in clear_out

    # 3) Encrypted live period with unknown KID -> MUST still fail-closed
    res._manifest_cache.clear()
    state["mpd"] = (
        f'<?xml version="1.0"?>'
        f'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" type="dynamic">'
        f'<Period id="live"><AdaptationSet mimeType="video/mp4">'
        f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="{stale_kid}"/>'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        f'</AdaptationSet></Period></MPD>'
    ).encode("utf-8")
    with pytest.raises(dgo_resolver.DgoChannelUnavailableError):
        res.get_manifest("cartoon-network", prefer_clearkey=True)


def test_prewarm_store_invalidates_on_dgo_state_mtime(tmp_path):
    m3u = (
        b"#EXTM3U\n"
        b'#EXTINF:-1 tvg-id="TyC Sports.ar" group-title="[20] DGO BACKUP",TyC Sports\n'
        b"#KODIPROP:inputstream=inputstream.adaptive\n"
        b"#KODIPROP:inputstream.adaptive.manifest_type=mpd\n"
        b"#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|http://127.0.0.1:18080/dgo/license/tyc-sports\n"
        b"http://127.0.0.1:18080/dgo/live/tyc-sports.mpd\n"
    )
    assert prewarm_store.save_playlist_snapshot(tmp_path, m3u, 18080, channel_count=1) is True
    assert prewarm_store.load_playlist_snapshot(tmp_path, 18080) is not None
    # Touch dgo_keys_vault.json newer than snapshot -> must invalidate prewarm
    vault = tmp_path / "dgo_keys_vault.json"
    vault.write_text('{"keys":{}}', encoding="utf-8")
    future = time.time() + 10.0
    import os
    os.utime(vault, (future, future))
    assert prewarm_store.load_playlist_snapshot(tmp_path, 18080) is None


def test_real_loopback_http_dgo_status_license_and_csrf(tmp_path):
    from resources.lib import utils as fp_utils

    kid_hex = "33" * 16
    key_hex = "44" * 16
    (tmp_path / "dgo_keys_vault.json").write_text(
        json.dumps({"version": 1, "keys": {kid_hex: {"key": key_hex, "slug": "tyc-sports"}}}),
        encoding="utf-8",
    )
    (tmp_path / "dgo_session.json").write_text(
        json.dumps({"id_token": _make_fake_jwt({"exp": int(time.time()) + 7200}), "device_id": "kodi-1"}),
        encoding="utf-8",
    )

    fake_res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(lambda *a: _FakeResp(200, b"{}")))
    http_server.FlowProxyHandler.close_dgo_resolver()
    srv = http_server.ThreadedHTTPServer(("127.0.0.1", 0), http_server.FlowProxyHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1) Disabled -> /dgo/status returns enabled=False without instantiating resolver
        with patch.object(fp_utils, "get_addon_setting", side_effect=lambda k, d="": "false" if k == "enable_dgo_backup" else d):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/dgo/status", timeout=5) as r:
                assert json.loads(r.read().decode("utf-8"))["enabled"] is False
            assert http_server.FlowProxyHandler.dgo_resolver is None

        # 2) Enabled -> /dgo/status + POST /dgo/license/tyc-sports (200) + CSRF Origin blocked (403)
        http_server.FlowProxyHandler.dgo_resolver = fake_res
        with patch.object(fp_utils, "get_addon_setting", side_effect=lambda k, d="": "true" if k == "enable_dgo_backup" else d):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/dgo/status", timeout=5) as r:
                st = json.loads(r.read().decode("utf-8"))
                assert st["enabled"] is True
                assert st["channels"] >= 90

            ck_req = json.dumps({"kids": [_b64url_nopad(kid_hex)], "type": "temporary"}).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/dgo/license/tyc-sports",
                data=ck_req,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.status == 200
                data = json.loads(r.read().decode("utf-8"))
                assert data["keys"][0]["k"] == _b64url_nopad(key_hex)

            # Anti-CSRF: cross-origin POST must be rejected with 403
            evil_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/dgo/license/tyc-sports",
                data=ck_req,
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(evil_req, timeout=5)
            assert exc_info.value.code == 403
    finally:
        http_server.FlowProxyHandler.close_dgo_resolver()
        srv.shutdown()
        srv.server_close()
        http_server.close_http_pools()


# ── 6. P1-1: Sync cache preservation + per-slug HTTP 422 SCLPC cooldown ────


def test_sync_remote_snapshots_preserves_valid_caches_when_identity_unchanged(tmp_path, monkeypatch):
    now = int(time.time())
    tok1 = _make_fake_jwt({"exp": now + 7200})
    tok2 = _make_fake_jwt({"exp": now + 10800})
    sess_path = tmp_path / dgo_resolver.DGO_PUBLIC_SESSION_FILENAME
    sess_path.write_text(json.dumps({"id_token": tok1, "device_id": "dev-1"}), encoding="utf-8")

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(lambda *a: _FakeResp(500, b"")))
    monkeypatch.setattr(dgo_resolver, "get_addon_setting", lambda k, d="": "https://example.invalid/dgo.json" if k == "dgo_session_source" else d)

    mono_now = time.monotonic()
    res._stream_cache["tyc-sports:dash"] = ("https://cdn.example.invalid/live.mpd", mono_now + 600.0)
    res._stream_cache["expired-ch:dash"] = ("https://cdn.example.invalid/old.mpd", mono_now - 10.0)
    res._manifest_cache["tyc-sports:ck"] = ("https://cdn.example.invalid/live.mpd", b"<MPD/>", mono_now + 10.0)
    res._drm_token_cache["live_1240"] = ("drm-tok-1", mono_now + 600.0)

    # 1) Same (id_token, device_id), sync returns True -> preserves valid caches, purges expired _stream_cache only
    monkeypatch.setattr(dgo_resolver, "sync_dgo_session_snapshot", lambda *a, **k: True)
    out = res.sync_remote_snapshots()
    assert out["session"] is True
    assert "tyc-sports:dash" in res._stream_cache
    assert "expired-ch:dash" not in res._stream_cache
    assert "tyc-sports:ck" in res._manifest_cache
    assert "live_1240" in res._drm_token_cache

    # 2) id_token changes -> clears all caches
    def _swap_token(*a, **k):
        sess_path.write_text(json.dumps({"id_token": tok2, "device_id": "dev-1"}), encoding="utf-8")
        return True

    monkeypatch.setattr(dgo_resolver, "sync_dgo_session_snapshot", _swap_token)
    res.sync_remote_snapshots()
    assert res._stream_cache == {}
    assert len(res._manifest_cache) == 0
    assert res._drm_token_cache == {}

    # 3) device_id changes -> clears all caches
    res._stream_cache["tyc-sports:dash"] = ("https://cdn.example.invalid/live.mpd", time.monotonic() + 600.0)
    res._manifest_cache["tyc-sports:ck"] = ("https://cdn.example.invalid/live.mpd", b"<MPD/>", time.monotonic() + 10.0)
    res._drm_token_cache["live_1240"] = ("drm-tok-1", time.monotonic() + 600.0)

    def _swap_device(*a, **k):
        sess_path.write_text(json.dumps({"id_token": tok2, "device_id": "dev-2"}), encoding="utf-8")
        return True

    monkeypatch.setattr(dgo_resolver, "sync_dgo_session_snapshot", _swap_device)
    res.sync_remote_snapshots()
    assert res._stream_cache == {}
    assert len(res._manifest_cache) == 0
    assert res._drm_token_cache == {}


def test_dgo_http_422_sclpc_applies_per_slug_cooldown_without_global_circuit(tmp_path):
    now = int(time.time())
    (tmp_path / dgo_resolver.DGO_PUBLIC_SESSION_FILENAME).write_text(
        json.dumps({"id_token": _make_fake_jwt({"exp": now + 7200}), "device_id": "kodi-1"}),
        encoding="utf-8",
    )

    calls = []

    def _handler(method, url, headers, data):
        payload = json.loads(data.decode("utf-8"))
        cid = payload.get("contentId")
        calls.append(cid)
        if cid == "CH0100000000036":  # tyc-sports
            return _FakeResp(
                422,
                b'{"code":"SCLPC","message":"Concurrent session limit reached"}',
                headers={"Retry-After": "90"},
            )
        return _FakeResp(
            200,
            json.dumps({
                "manifest": {"dash": {"primary": "https://cdn.example.invalid/hbo.mpd?hdnts=exp=9999999999"}},
                "drmId": "Live_1140",
            }).encode("utf-8"),
        )

    res = dgo_resolver.DgoResolver(profile_dir=tmp_path, http_pool=_FakeHttpPool(_handler))

    # First call for tyc-sports hits Authorizer -> 422 SCLPC -> DgoChannelUnavailableError
    with pytest.raises(dgo_resolver.DgoChannelUnavailableError):
        res.resolve_stream_url("tyc-sports")
    assert len(calls) == 1
    assert not (tmp_path / dgo_resolver.DGO_CIRCUIT_FILENAME).exists()
    assert res.get_status()["circuit_open"] is False

    # Second call for tyc-sports during cooldown skips Authorizer completely
    with pytest.raises(dgo_resolver.DgoChannelUnavailableError):
        res.resolve_stream_url("tyc-sports")
    assert len(calls) == 1

    # Other channel (hbo) is NOT affected and resolves normally
    hbo_url = res.resolve_stream_url("hbo")
    assert "hbo.mpd" in hbo_url
    assert len(calls) == 2

    # clear_caches also clears per-slug cooldown
    res.clear_caches()
    assert res._slug_backoff_until == {}



# ── 16. DGO multi-Period SCTE-35 coalescing (MediaTailor ad breaks) ────────

_KID_A = "11223344556677889900aabbccddeeff"
_KID_B = "abcdef0123456789abcdef0123456789"


def _dgo_period_xml(
    pid,
    *,
    start,
    pto,
    start_number,
    duration="PT10S",
    kid=_KID_A,
    init="init.mp4",
    media="seg-$Number$.m4s",
    timeline="<S t=\"0\" d=\"90000\" r=\"9\"/>",
    as_id="as-main",
    mime="video/mp4",
):
    duration_attr = f' duration="{duration}"' if duration is not None else ""
    start_number_attr = f' startNumber="{start_number}"' if start_number is not None else ""
    if kid:
        cps = (
            f'<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" '
            f'cenc:default_KID="{kid}"/>'
            f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>'
        )
    else:
        cps = ""
    return (
        f'<Period id="{pid}" start="{start}"{duration_attr}>'
        f'<AdaptationSet id="{as_id}" mimeType="{mime}" lang="es">'
        f'{cps}'
        f'<SegmentTemplate timescale="90000" presentationTimeOffset="{pto}" '
        f'{start_number_attr} initialization="{init}" media="{media}">'
        f'<SegmentTimeline>{timeline}</SegmentTimeline>'
        f'</SegmentTemplate>'
        f'<Representation id="v1" bandwidth="2000000" codecs="avc1.64001f"/>'
        f'</AdaptationSet></Period>'
    )


def _dgo_mpd_root(*periods):
    xml = (
        '<?xml version="1.0"?>'
        '<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="urn:mpeg:cenc:2013" '
        'type="dynamic" availabilityStartTime="2026-12-05T00:00:00Z" '
        'publishTime="2026-12-05T01:00:00Z" minBufferTime="PT4S">'
        + "".join(periods)
        + "</MPD>"
    )
    return ET.fromstring(xml.encode("utf-8"))


def _periods(root):
    return [c for c in list(root) if c.tag.rsplit("}", 1)[-1] == "Period"]


def _timeline_segments(period):
    return [
        e
        for e in period.iter()
        if e.tag.rsplit("}", 1)[-1] == "S"
    ]


def _clear_key_count(period):
    return sum(
        1
        for e in period.iter()
        if e.tag.rsplit("}", 1)[-1] == "ContentProtection"
        and dgo_resolver.CLEARKEY_SCHEME_ID in (e.attrib.get("schemeIdUri") or "")
    )


def test_coalesce_contiguous_scte35_periods_merges_three_into_single_live_period():
    """dsports-like case: 3 contiguous SCTE-35 Periods -> one Period that survives prune."""
    root = _dgo_mpd_root(
        _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="0" d="90000" r="9"/>'),
        _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                        timeline='<S t="900000" d="90000" r="9"/>'),
        _dgo_period_xml("p3", start="PT20S", pto="1800000", start_number="21",
                        duration=None, timeline='<S t="1800000" d="90000" r="9"/>'),
    )

    assert dgo_resolver._coalesce_contiguous_periods(root) == 2
    periods = _periods(root)
    assert len(periods) == 1

    merged = periods[0]
    assert merged.attrib["id"] == "p1"
    assert merged.attrib["start"] == "PT0S"
    assert "duration" not in merged.attrib
    tmpl = next(e for e in merged.iter() if e.tag.rsplit("}", 1)[-1] == "SegmentTemplate")
    assert tmpl.attrib["presentationTimeOffset"] == "0"
    assert tmpl.attrib["startNumber"] == "1"
    assert tmpl.attrib["timescale"] == "90000"
    as_elem = next(e for e in merged if e.tag.rsplit("}", 1)[-1] == "AdaptationSet")
    assert as_elem.attrib["id"] == "as-main"
    assert len(_timeline_segments(merged)) == 3

    # Merged open Period (no duration) remains the live one after pruning.
    assert dgo_resolver._prune_to_live_period(root) == 0
    periods = _periods(root)
    assert len(periods) == 1
    assert periods[0].attrib["id"] == "p1"
    assert "duration" not in periods[0].attrib
    assert len(_timeline_segments(periods[0])) == 3


def test_coalesce_does_not_merge_clear_ad_period_and_keeps_it_unprotected():
    """A clear ad Period is neither merged nor given a spurious ClearKey ContentProtection."""
    root = _dgo_mpd_root(
        _dgo_period_xml("content", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="0" d="90000" r="9"/>'),
        _dgo_period_xml("ad", start="PT10S", pto="900000", start_number="11",
                        kid=None, timeline='<S t="900000" d="90000" r="9"/>'),
    )

    assert dgo_resolver._coalesce_contiguous_periods(root) == 0
    periods = _periods(root)
    assert [p.attrib["id"] for p in periods] == ["content", "ad"]

    out = dgo_resolver._rewrite_dgo_mpd_root(
        root,
        "https://cdn.example.invalid/live/x/manifest.mpd?hdnts=exp=9999999999",
        clearkey_default_kid=_KID_A,
        already_pruned=True,
    )
    out_root = ET.fromstring(out)
    by_id = {p.attrib["id"]: p for p in _periods(out_root)}
    assert _clear_key_count(by_id["content"]) == 1
    assert _clear_key_count(by_id["ad"]) == 0


def test_coalesce_rejects_different_kid_init_startnumber_or_timeline_gap():
    """Strict compatibility gates: KID, init, startNumber and timeline gaps block merging."""
    scenarios = [
        # Different KID.
        [
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                            kid=_KID_B, timeline='<S t="900000" d="90000" r="9"/>'),
        ],
        # Different initialization template.
        [
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                            init="init2.mp4", timeline='<S t="900000" d="90000" r="9"/>'),
        ],
        # startNumber gap (expected 11, got 12).
        [
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="12",
                            timeline='<S t="900000" d="90000" r="9"/>'),
        ],
        # SegmentTimeline gap greater than one timescale unit.
        [
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                            timeline='<S t="1000000" d="90000" r="9"/>'),
        ],
        # Missing SegmentTimeline segments.
        [
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                            timeline=""),
        ],
    ]
    for periods_xml in scenarios:
        root = _dgo_mpd_root(*periods_xml)
        assert dgo_resolver._coalesce_contiguous_periods(root) == 0
        assert [p.attrib["id"] for p in _periods(root)] == ["p1", "p2"]


def test_coalesce_period_level_drm_does_not_leak_clearkey_to_clear_ad_period():
    """ContentProtection directly under one Period must not protect a different clear Period."""
    kid = _KID_A
    encrypted_period = (
        f'<Period id="content" start="PT0S" duration="PT10S">'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" '
        f'cenc:default_KID="{kid}"/>'
        f'<AdaptationSet id="as-content" mimeType="video/mp4">'
        f'<SegmentTemplate timescale="90000" startNumber="1" initialization="init.mp4" '
        f'media="seg-$Number$.m4s"><SegmentTimeline><S t="0" d="90000" r="9"/>'
        f'</SegmentTimeline></SegmentTemplate>'
        f'<Representation id="v1" bandwidth="2000000"/>'
        f'</AdaptationSet></Period>'
    )
    ad_period = (
        f'<Period id="ad" start="PT10S" duration="PT10S">'
        f'<AdaptationSet id="as-ad" mimeType="video/mp4">'
        f'<SegmentTemplate timescale="90000" startNumber="11" initialization="ad-init.mp4" '
        f'media="ad-seg-$Number$.m4s"><SegmentTimeline><S t="900000" d="90000" r="9"/>'
        f'</SegmentTimeline></SegmentTemplate>'
        f'<Representation id="v1" bandwidth="2000000"/>'
        f'</AdaptationSet></Period>'
    )
    root = _dgo_mpd_root(encrypted_period, ad_period)

    out = dgo_resolver._rewrite_dgo_mpd_root(
        root,
        "https://cdn.example.invalid/live/x/manifest.mpd?hdnts=exp=9999999999",
        clearkey_default_kid=kid,
        already_pruned=True,
    )
    out_root = ET.fromstring(out)
    by_id = {p.attrib["id"]: p for p in _periods(out_root)}
    assert _clear_key_count(by_id["content"]) == 1
    assert _clear_key_count(by_id["ad"]) == 0
    assert kid not in ET.tostring(by_id["ad"], encoding="unicode")


def test_coalesce_partial_merge_keeps_clear_ad_and_following_content_separate():
    """[P1 content, P2 content/SCTE35, P3 clear ad, P4 content] -> merge only P1+P2."""
    root = _dgo_mpd_root(
        _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="0" d="90000" r="9"/>'),
        _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                        timeline='<S t="900000" d="90000" r="9"/>'),
        _dgo_period_xml("p3", start="PT20S", pto="1800000", start_number="21",
                        kid=None, timeline='<S t="1800000" d="90000" r="9"/>'),
        _dgo_period_xml("p4", start="PT30S", pto="2700000", start_number="31",
                        timeline='<S t="2700000" d="90000" r="9"/>'),
    )

    assert dgo_resolver._coalesce_contiguous_periods(root) == 1
    periods = _periods(root)
    assert [p.attrib["id"] for p in periods] == ["p1", "p3", "p4"]
    assert len(_timeline_segments(periods[0])) == 2
    assert len(_timeline_segments(periods[1])) == 1
    assert len(_timeline_segments(periods[2])) == 1
    assert periods[0].attrib["duration"] == "PT20.000S"


def test_coalesce_ignores_static_or_single_period_mpd():
    root = _dgo_mpd_root(
        _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="0" d="90000" r="9"/>'),
        _dgo_period_xml("p2", start="PT10S", pto="900000", start_number="11",
                        timeline='<S t="900000" d="90000" r="9"/>'),
    )
    root.set("type", "static")
    assert dgo_resolver._coalesce_contiguous_periods(root) == 0
    assert len(_periods(root)) == 2

    single = _dgo_mpd_root(
        _dgo_period_xml("only", start="PT0S", pto="0", start_number="1",
                        duration=None, timeline='<S t="0" d="90000" r="9"/>'),
    )
    assert dgo_resolver._coalesce_contiguous_periods(single) == 0
    assert len(_periods(single)) == 1


def test_coalesce_rejects_missing_startnumber_when_media_uses_number():
    """``$Number$`` media requires an explicit integer ``startNumber`` on both Periods."""
    for missing in ("p1", "p2"):
        p1_sn = None if missing == "p1" else "1"
        p2_sn = None if missing == "p2" else "11"
        root = _dgo_mpd_root(
            _dgo_period_xml("p1", start="PT0S", pto="0", start_number=p1_sn,
                            timeline='<S t="0" d="90000" r="9"/>'),
            _dgo_period_xml("p2", start="PT10S", pto="900000", start_number=p2_sn,
                            timeline='<S t="900000" d="90000" r="9"/>'),
        )
        assert dgo_resolver._coalesce_contiguous_periods(root) == 0
        assert [p.attrib["id"] for p in _periods(root)] == ["p1", "p2"]


def test_coalesce_rejects_period_start_presentation_time_offset_break():
    """``Period@start - presentationTimeOffset / timescale`` must stay continuous (<50 ms)."""
    root = _dgo_mpd_root(
        _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="0" d="90000" r="9"/>'),
        _dgo_period_xml("p2", start="PT10S", pto="850000", start_number="11",
                        timeline='<S t="900000" d="90000" r="9"/>'),
    )
    assert dgo_resolver._coalesce_contiguous_periods(root) == 0
    assert [p.attrib["id"] for p in _periods(root)] == ["p1", "p2"]


def test_coalesce_rejects_missing_explicit_t_on_first_segment_of_second_period():
    """A missing @t on the incoming Period's first <S> must never be treated as 0."""
    root = _dgo_mpd_root(
        _dgo_period_xml("p1", start="PT0S", pto="0", start_number="1",
                        timeline='<S t="-90000" d="90000" r="0"/>'),
        _dgo_period_xml("p2", start="PT0S", pto="0", start_number="2",
                        timeline='<S d="90000" r="0"/>'),
    )
    # Everything else (timeline continuity, startNumber, PTO invariant) would allow
    # the merge; only the missing explicit @t must block it.
    assert dgo_resolver._coalesce_contiguous_periods(root) == 0
    assert [p.attrib["id"] for p in _periods(root)] == ["p1", "p2"]


def test_rewrite_period_level_drm_does_not_inject_clearkey_into_clear_text_subtitles():
    """Inherited Period/MPD DRM must not add ClearKey to text/image AdaptationSets."""
    kid = _KID_A
    period = (
        f'<Period id="content" start="PT0S" duration="PT10S">'
        f'<ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" '
        f'cenc:default_KID="{kid}"/>'
        f'<AdaptationSet id="as-video" mimeType="video/mp4">'
        f'<Representation id="v1" bandwidth="2000000"/>'
        f'</AdaptationSet>'
        f'<AdaptationSet id="as-subs" contentType="text" mimeType="application/ttml+xml" lang="es">'
        f'<Representation id="s1" bandwidth="1000"/>'
        f'</AdaptationSet></Period>'
    )
    root = _dgo_mpd_root(period)

    out = dgo_resolver._rewrite_dgo_mpd_root(
        root,
        "https://cdn.example.invalid/live/x/manifest.mpd?hdnts=exp=9999999999",
        clearkey_default_kid=kid,
        already_pruned=True,
    )
    out_root = ET.fromstring(out)
    period_out = {p.attrib["id"]: p for p in _periods(out_root)}["content"]
    as_by_id = {
        a.attrib["id"]: a
        for a in period_out
        if a.tag.rsplit("}", 1)[-1] == "AdaptationSet"
    }
    assert _clear_key_count(as_by_id["as-video"]) == 1
    assert _clear_key_count(as_by_id["as-subs"]) == 0
    assert kid not in ET.tostring(as_by_id["as-subs"], encoding="unicode")

