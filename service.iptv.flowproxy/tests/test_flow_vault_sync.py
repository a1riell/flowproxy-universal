"""Unit tests for v2.1.12 encrypted auto-sync Flow ClearKey vault."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest

ADDON_ROOT = Path(__file__).resolve().parent.parent
if str(ADDON_ROOT) not in sys.path:
    sys.path.insert(0, str(ADDON_ROOT))

from resources.lib import flow_keys, http_server, snapshot_sync

KID_1 = "11" * 16
KEY_1 = "aa" * 16
KID_2 = "22" * 16
KEY_2 = "bb" * 16
KID_3 = "33" * 16
KEY_3 = "cc" * 16


def _encode_dat(doc: dict, dat_key: str) -> bytes:
    raw = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    kb = hashlib.sha256(dat_key.encode("utf-8")).digest()
    xored = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw))
    return base64.b64encode(xored)


def _sample_vault(keys_map: dict, updated_at: str = "2026-12-23T01:00:00Z") -> dict:
    return {"updated_at": updated_at, "keys": keys_map}


class _FakeResp:
    def __init__(self, body: bytes, status: int = 200, etag: str = ""):
        self._body = body
        self.status = status
        self.code = status
        self.headers = {"ETag": etag} if etag else {}

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_sync_flow_vault_encrypted_gist_fragment_etag_304_and_0600(monkeypatch, tmp_path):
    snapshot_sync.clear_etag_cache()
    dat_key = "unit-test-only-random-key"
    doc = _sample_vault(
        {
            KID_1: {"key": KEY_1, "name": "Canal Uno"},
            KID_2: {"key": KEY_2, "name": "Canal Dos"},
        },
        updated_at="2026-12-23T02:00:00Z",
    )
    gist_payload = json.dumps(
        {
            "files": {
                "flow_keys_vault.dat": {
                    "content": _encode_dat(doc, dat_key).decode("ascii"),
                    "truncated": False,
                }
            }
        }
    ).encode("utf-8")

    seen_if_none_match = []

    def _fake_urlopen(req, timeout=15.0, context=None):
        inm = req.get_header("If-none-match")
        seen_if_none_match.append(inm)
        if inm == '"etag-v1"':
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", hdrs=None, fp=None)
        return _FakeResp(gist_payload, status=200, etag='"etag-v1"')

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    target = tmp_path / "profile" / "flow_keys_vault.json"
    source = "https://api.github.com/gists/example-id#flow_keys_vault.dat"

    updated = snapshot_sync.sync_flow_keys_vault(source, target, dat_key=dat_key, use_etag=True)
    assert updated is True
    assert target.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    saved = json.loads(target.read_text(encoding="utf-8"))
    assert saved["coordinator_managed"] is True
    assert set(saved["keys"]) == {KID_1, KID_2}

    # Second call sends ETag and receives 304 -> returns False without rewriting
    updated_again = snapshot_sync.sync_flow_keys_vault(source, target, dat_key=dat_key, use_etag=True)
    assert updated_again is False
    assert seen_if_none_match[-1] == '"etag-v1"'


def test_sync_flow_vault_plain_https_json_backward_compat(monkeypatch, tmp_path):
    snapshot_sync.clear_etag_cache()
    doc = _sample_vault({KID_1: {"key": KEY_1, "name": "Canal Plano"}})
    raw = json.dumps(doc).encode("utf-8")

    monkeypatch.setattr(
        snapshot_sync,
        "fetch_external_asset",
        lambda source, max_bytes=0, verify_tls=True, timeout=15.0: raw,
    )
    target = tmp_path / "flow_keys_vault.json"
    updated = snapshot_sync.sync_flow_keys_vault(
        "https://example.invalid/flow_keys_vault.json", target, dat_key="", use_etag=True
    )
    assert updated is True
    saved = json.loads(target.read_text(encoding="utf-8"))
    assert saved["keys"][KID_1]["key"] == KEY_1


@pytest.mark.parametrize(
    "forbidden_field",
    [
        "refresh_token",
        "id_token",
        "access_token",
        "userDeviceToken",
        "profile_token",
        "oauth_basic_auth",
        "oauth_api_key",
    ],
)
def test_sync_flow_vault_rejects_session_material(monkeypatch, tmp_path, forbidden_field):
    snapshot_sync.clear_etag_cache()
    bad_doc = _sample_vault({KID_1: {"key": KEY_1}})
    bad_doc[forbidden_field] = "forbidden-value"
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: bad_doc)

    target = tmp_path / "flow_keys_vault.json"
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is False
    assert not target.exists()


def test_sync_flow_vault_anti_downgrade_guards(monkeypatch, tmp_path):
    snapshot_sync.clear_etag_cache()
    target = tmp_path / "flow_keys_vault.json"
    initial = _sample_vault(
        {
            KID_1: {"key": KEY_1},
            KID_2: {"key": KEY_2},
        },
        updated_at="2026-12-23T10:00:00Z",
    )
    target.write_text(json.dumps(initial), encoding="utf-8")

    # Older updated_at rejected even with more keys
    older = _sample_vault(
        {
            KID_1: {"key": KEY_1},
            KID_2: {"key": KEY_2},
            KID_3: {"key": KEY_3},
        },
        updated_at="2026-12-23T09:00:00Z",
    )
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: older)
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is False

    # Same updated_at with fewer keys rejected
    fewer_same_ts = _sample_vault(
        {KID_1: {"key": KEY_1}},
        updated_at="2026-12-23T10:00:00Z",
    )
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: fewer_same_ts)
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is False

    # Missing updated_at with fewer keys rejected
    fewer_no_ts = {"keys": {KID_1: {"key": KEY_1}}}
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: fewer_no_ts)
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is False

    # Invalid key structure rejected
    bad_entry = _sample_vault({KID_1: KEY_1}, updated_at="2026-12-24T00:00:00Z")
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: bad_entry)
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is False

    # Newer updated_at accepted
    newer = _sample_vault(
        {KID_1: {"key": KEY_1}, KID_2: {"key": KEY_2}, KID_3: {"key": KEY_3}},
        updated_at="2026-12-23T12:00:00Z",
    )
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: newer)
    assert snapshot_sync.sync_flow_keys_vault("https://example.invalid/v.json", target) is True
    assert set(json.loads(target.read_text(encoding="utf-8"))["keys"]) == {KID_1, KID_2, KID_3}


def test_flow_vault_offline_cold_start_embedded_fallback(monkeypatch, tmp_path):
    profile_dir = tmp_path / "profile"
    embedded = tmp_path / "embedded_flow_keys_vault.json"
    embedded.write_text(
        json.dumps(_sample_vault({KID_1: {"key": KEY_1, "name": "Offline Fallback"}})),
        encoding="utf-8",
    )

    monkeypatch.setattr(flow_keys, "get_addon_profile_dir", lambda: profile_dir)
    monkeypatch.setattr(
        snapshot_sync,
        "sync_flow_keys_vault",
        lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("offline")),
    )
    monkeypatch.setattr(
        flow_keys.FlowKeyVault,
        "_embedded_vault_path",
        lambda self: embedded,
    )

    vault = flow_keys.FlowKeyVault(
        vault_source="https://api.github.com/gists/example-id#flow_keys_vault.dat",
        vault_key="test-key",
    )
    assert vault.key_count == 1
    assert vault.get_key(KID_1) == KEY_1


def test_flow_vault_cold_start_persists_embedded_to_profile_0600(monkeypatch, tmp_path):
    profile_dir = tmp_path / "profile"
    embedded = tmp_path / "embedded_flow_keys_vault.json"
    embedded_payload = json.dumps(_sample_vault({KID_1: {"key": KEY_1, "name": "Day One"}}))
    embedded.write_text(embedded_payload, encoding="utf-8")

    monkeypatch.setattr(flow_keys, "get_addon_profile_dir", lambda: profile_dir)
    monkeypatch.setattr(
        flow_keys.FlowKeyVault,
        "_embedded_vault_path",
        lambda self: embedded,
    )

    # No remote source configured: embedded vault is copied atomically to profile_dir with 0o600
    vault = flow_keys.FlowKeyVault(vault_source="", vault_key="")
    persisted = profile_dir / "flow_keys_vault.json"
    assert vault.key_count == 1
    assert vault.get_key(KID_1) == KEY_1
    assert persisted.is_file()
    assert vault.vault_path == persisted
    if os.name != "nt":
        assert stat.S_IMODE(persisted.stat().st_mode) == 0o600
    assert json.loads(persisted.read_text(encoding="utf-8"))["keys"][KID_1]["key"] == KEY_1

    # Also verify existing profile vault is never overwritten by embedded copy
    updated_payload = json.dumps(_sample_vault({KID_2: {"key": KEY_2, "name": "Newer Profile"}}))
    persisted.write_text(updated_payload, encoding="utf-8")
    vault2 = flow_keys.FlowKeyVault(vault_source="", vault_key="")
    assert vault2.key_count == 1
    assert vault2.get_key(KID_2) == KEY_2
    assert vault2.get_key(KID_1) is None


def test_flow_vault_sync_remote_reloads_in_memory(monkeypatch, tmp_path):
    profile_dir = tmp_path / "profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    cached = profile_dir / "flow_keys_vault.json"
    cached.write_text(
        json.dumps(_sample_vault({KID_1: {"key": KEY_1}}, updated_at="2026-12-23T01:00:00Z")),
        encoding="utf-8",
    )

    monkeypatch.setattr(flow_keys, "get_addon_profile_dir", lambda: profile_dir)
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: None)

    vault = flow_keys.FlowKeyVault(
        vault_source="https://api.github.com/gists/example-id#flow_keys_vault.dat",
        vault_key="test-key",
    )
    assert vault.key_count == 1
    assert vault.get_key(KID_2) is None

    updated_doc = _sample_vault(
        {KID_1: {"key": KEY_1}, KID_2: {"key": KEY_2}},
        updated_at="2026-12-23T05:00:00Z",
    )
    monkeypatch.setattr(snapshot_sync, "fetch_remote_snapshot", lambda *a, **k: updated_doc)

    assert vault.sync_remote(force=True) is True
    assert vault.key_count == 2
    assert vault.get_key(KID_2) == KEY_2


def test_handle_sync_includes_flow_vault_synced(monkeypatch):
    class _FakeVault:
        def __init__(self):
            self.sync_calls = []

        def sync_remote(self, force=False):
            self.sync_calls.append(force)
            return True

        def load(self, force=False, sync_remote=True):
            return 2

    fake_vault = _FakeVault()
    monkeypatch.setattr(http_server, "get_default_vault", lambda: fake_vault)
    monkeypatch.setattr(http_server, "disney_active", lambda force=False: False)
    monkeypatch.setattr(http_server, "_dgo_setting_enabled", lambda: False)
    monkeypatch.setattr(
        http_server,
        "get_epg_provider",
        lambda: SimpleNamespace(_schedule_epg_refresh=lambda force=False: False),
    )

    handler = object.__new__(http_server.FlowProxyHandler)
    body = io.BytesIO()
    handler.wfile = body
    captured = {}
    handler.send_response = lambda code: captured.setdefault("status", code)
    handler.send_header = lambda k, v: None
    handler.end_headers = lambda: None
    handler._write_body = lambda data: body.write(data)
    handler.magma_resolver = None
    handler.get_magma_resolver = lambda: None

    resolver = SimpleNamespace(_slug_mappings={}, _channel_cache={})
    handler._handle_sync(resolver)

    assert captured["status"] == 200
    assert fake_vault.sync_calls == [True]
    doc = json.loads(body.getvalue().decode("utf-8"))
    assert doc["flow_vault_synced"] is True
    assert doc["vault_keys"] == 2
    assert doc["version"] == "2.1.12"
