"""Tests for optional LAN mirror validation, caching and Gist fallback."""

from __future__ import annotations

import gzip
import io
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from resources.lib import flow_epg, lan_mirror, snapshot_sync

_MIRROR_BASE = "http://127.0.0.1:8080/mirror"
_GIST_SOURCE = "https://api.github.com/gists/0123456789abcdef#snap.json"
_EPG_SOURCE = "https://epg.example.invalid/guide.xml"


class _FakeResponse:
    def __init__(self, body=b"", headers=None, status=200, chunked=True):
        self._body = bytes(body or b"")
        self._offset = 0
        self.headers = headers or {}
        self.status = status
        self._chunked = chunked
        self.read_sizes = []

    def read(self, amount=-1):
        self.read_sizes.append(amount)
        if not self._chunked or amount is None or amount < 0:
            out = self._body[self._offset:]
            self._offset = len(self._body)
            return out
        out = self._body[self._offset:self._offset + amount]
        self._offset += len(out)
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _make_xmltv(min_bytes=70_000):
    head = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<tv generator-info-name="flowproxy-test" source-info-name="Test">\n'
        b'  <channel id="ch1"><display-name>Canal 1</display-name></channel>\n'
    )
    prog = (
        b'  <programme start="20261128000000 +0000" stop="20261128010000 +0000" '
        b'channel="ch1"><title lang="es">Programa</title></programme>\n'
    )
    repeats = max(1, (min_bytes - len(head) - len(b"</tv>\n")) // len(prog) + 1)
    return head + prog * repeats + b"</tv>\n"


def _patch_settings(monkeypatch, **values):
    def _get(key, default=""):
        return str(values[key]) if key in values else default

    monkeypatch.setattr(lan_mirror, "get_addon_setting", _get)
    monkeypatch.setattr(flow_epg, "get_addon_setting", _get)


@pytest.fixture(autouse=True)
def _reset_lan_mirror_state():
    lan_mirror.reset_mirror_state()
    snapshot_sync.clear_etag_cache()
    yield
    lan_mirror.reset_mirror_state()
    snapshot_sync.clear_etag_cache()


def test_default_empty_lan_mirror_url_performs_no_lan_io(monkeypatch, tmp_path):
    _patch_settings(
        monkeypatch,
        epg_source=_EPG_SOURCE,
        enable_epg="true",
    )
    monkeypatch.setattr(
        lan_mirror,
        "open_lan_mirror_url",
        lambda *a, **k: pytest.fail("LAN mirror must not be contacted by default"),
    )
    assert lan_mirror.build_lan_mirror_url(_GIST_SOURCE) is None

    monkeypatch.setattr(
        snapshot_sync,
        "fetch_external_asset",
        lambda *a, **k: b'{"access_token": "tok"}',
    )
    assert snapshot_sync.fetch_remote_snapshot("https://example.invalid/snap.json") == {
        "access_token": "tok"
    }

    profile = tmp_path / "profile"
    profile.mkdir()
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: profile)
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeResponse(_make_xmltv()),
    )
    provider = flow_epg.FlowEPGProvider(strip_remote_icons=False)
    assert provider._download_epg_fallback(force=True) == profile / "epg.xml"


@pytest.mark.parametrize(
    "raw_url",
    [
        "http://8.8.8.8",
        "http://1.1.1.1:8080/mirror",
        "http://[2001:4860:4860::8888]/mirror",
        "http://example.com/mirror",
        "http://192.168.1.10.example.com/mirror",
        "https://192.168.1.10/mirror",
        "http://user:pass@192.168.1.10/mirror",
        "http://user@192.168.1.10/mirror",
        "http://192.168.1.10/mirror?token=1",
        "http://192.168.1.10/mirror#fragment",
        "http://169.254.1.1/mirror",
        "http://224.0.0.1/mirror",
    ],
)
def test_invalid_lan_mirror_urls_are_rejected(raw_url):
    assert lan_mirror.is_valid_lan_mirror_url(raw_url) == ""
    with pytest.raises(ValueError):
        lan_mirror.open_lan_mirror_url(raw_url)


def test_valid_private_lan_mirror_urls_are_normalized():
    assert (
        lan_mirror.is_valid_lan_mirror_url("http://192.168.1.10:8080/mirror/")
        == "http://192.168.1.10:8080/mirror"
    )
    assert (
        lan_mirror.is_valid_lan_mirror_url("http://127.0.0.1:18080")
        == "http://127.0.0.1:18080"
    )
    assert (
        lan_mirror.is_valid_lan_mirror_url("http://[fd00::1]:8080/mirror/")
        == "http://[fd00::1]:8080/mirror"
    )


def test_redirect_302_is_rejected_by_mirror_guard():
    handler = lan_mirror._NoRedirect()
    req = urllib.request.Request("http://192.168.1.10/snap.bin")
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        handler.redirect_request(req, None, 302, "Found", {}, "http://192.168.1.10/other")
    assert excinfo.value.code == 302
    with pytest.raises(urllib.error.HTTPError) as excinfo2:
        handler.http_error_302(req, None, 302, "Found", {})
    assert excinfo2.value.code == 302


def test_snapshot_lan_hit_etag_304_uses_separate_lan_cache_key(monkeypatch):
    _patch_settings(monkeypatch, lan_mirror_url=_MIRROR_BASE)
    snapshot_sync._ETAG_CACHE[_GIST_SOURCE] = '"https-etag"'
    calls = []

    def _fake_open(url, *, headers=None, timeout=0):
        calls.append((url, dict(headers or {}), timeout))
        if len(calls) == 1:
            return _FakeResponse(
                b'{"access_token": "lan-tok"}',
                headers={"ETag": '"lan-etag-1"'},
            )
        raise urllib.error.HTTPError(
            url, 304, "Not Modified", {}, io.BytesIO(b"")
        )

    monkeypatch.setattr(snapshot_sync, "open_lan_mirror_url", _fake_open)
    monkeypatch.setattr(
        snapshot_sync.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("Gist/HTTPS must not be contacted on LAN hit"),
    )
    monkeypatch.setattr(
        snapshot_sync,
        "fetch_external_asset",
        lambda *a, **k: pytest.fail("HTTPS asset must not be contacted on LAN hit"),
    )

    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=30.0) == {
        "access_token": "lan-tok"
    }
    assert len(calls) == 1
    assert calls[0][0] == _MIRROR_BASE + "/snap.json"
    assert calls[0][2] <= 3.0
    assert "If-None-Match" not in calls[0][1]
    assert snapshot_sync._ETAG_CACHE[f"lan:{_GIST_SOURCE}"] == '"lan-etag-1"'
    assert snapshot_sync._ETAG_CACHE[_GIST_SOURCE] == '"https-etag"'

    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=30.0) is None
    assert len(calls) == 2
    assert calls[1][2] <= 3.0
    assert calls[1][1].get("If-None-Match") == '"lan-etag-1"'


def test_epg_lan_hit_gzip_writes_xml_and_gz(monkeypatch, tmp_path):
    profile = tmp_path / "profile"
    profile.mkdir()
    _patch_settings(monkeypatch, epg_source=_EPG_SOURCE, lan_mirror_url=_MIRROR_BASE)
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: profile)

    xml = _make_xmltv(90_000)
    wire = gzip.compress(xml, compresslevel=6)
    lan_calls = []

    def _fake_open(url, *, headers=None, timeout=0):
        lan_calls.append((url, dict(headers or {}), timeout))
        return _FakeResponse(wire, headers={"Content-Encoding": "gzip"})

    monkeypatch.setattr(flow_epg, "open_lan_mirror_url", _fake_open)
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("Gist/HTTPS must not be contacted on LAN hit"),
    )

    provider = flow_epg.FlowEPGProvider(strip_remote_icons=False)
    result = provider._download_epg_fallback(force=True)
    assert result == profile / "epg.xml"
    assert (profile / "epg.xml").read_bytes() == xml
    assert gzip.decompress((profile / "epg.xml.gz").read_bytes()) == xml
    assert len(lan_calls) == 1
    assert lan_calls[0][0] == _MIRROR_BASE + "/guide.xml"
    assert lan_calls[0][2] <= 4.0
    assert lan_calls[0][1].get("Accept-Encoding") == "gzip"
    assert not list(profile.glob(".*.tmp-*"))


def test_snapshot_lan_failure_falls_back_to_gist_with_cooldown_and_reset(monkeypatch):
    _patch_settings(monkeypatch, lan_mirror_url=_MIRROR_BASE)
    lan_calls = []
    https_calls = []

    def _fake_lan_open(url, *, headers=None, timeout=0):
        lan_calls.append(url)
        raise OSError("LAN mirror down")

    meta = json.dumps(
        {
            "files": {
                "snap.json": {
                    "content": '{"access_token": "gist-tok"}',
                    "truncated": False,
                }
            }
        }
    ).encode("utf-8")

    def _fake_urlopen(req, timeout=None, context=None):
        https_calls.append(getattr(req, "full_url", str(req)))
        return _FakeResponse(meta)

    monkeypatch.setattr(snapshot_sync, "open_lan_mirror_url", _fake_lan_open)
    monkeypatch.setattr(snapshot_sync.urllib.request, "urlopen", _fake_urlopen)

    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=8.0) == {
        "access_token": "gist-tok"
    }
    assert len(lan_calls) == 1
    assert len(https_calls) == 1
    remaining = lan_mirror._MIRROR_FAIL_UNTIL - time.monotonic()
    assert 115.0 < remaining <= 121.0

    # During the 120 s cooldown the LAN mirror is skipped and Gist is used.
    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=8.0) == {
        "access_token": "gist-tok"
    }
    assert len(lan_calls) == 1
    assert len(https_calls) == 2

    lan_mirror.reset_mirror_state()
    assert lan_mirror.build_lan_mirror_url(_GIST_SOURCE) == _MIRROR_BASE + "/snap.json"
    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=8.0) == {
        "access_token": "gist-tok"
    }
    assert len(lan_calls) == 2
    assert len(https_calls) == 3


def test_snapshot_lan_invalid_payload_falls_back_to_gist(monkeypatch):
    _patch_settings(monkeypatch, lan_mirror_url=_MIRROR_BASE)
    lan_calls = []
    https_calls = []

    def _fake_lan_open(url, *, headers=None, timeout=0):
        lan_calls.append(url)
        return _FakeResponse(b"not-json-at-all", headers={"ETag": '"bad"'})

    meta = json.dumps(
        {
            "files": {
                "snap.json": {
                    "content": '{"access_token": "gist-tok"}',
                    "truncated": False,
                }
            }
        }
    ).encode("utf-8")

    def _fake_urlopen(req, timeout=None, context=None):
        https_calls.append(getattr(req, "full_url", str(req)))
        return _FakeResponse(meta)

    monkeypatch.setattr(snapshot_sync, "open_lan_mirror_url", _fake_lan_open)
    monkeypatch.setattr(snapshot_sync.urllib.request, "urlopen", _fake_urlopen)

    assert snapshot_sync.fetch_remote_snapshot(_GIST_SOURCE, timeout=8.0) == {
        "access_token": "gist-tok"
    }
    assert len(lan_calls) == 1
    assert len(https_calls) == 1


@pytest.mark.parametrize("failure_mode", ["exception", "invalid_payload"])
def test_epg_lan_failure_falls_back_to_gist_with_cooldown_and_refresh_reset(
    monkeypatch, tmp_path, failure_mode
):
    profile = tmp_path / "profile"
    profile.mkdir()
    _patch_settings(monkeypatch, epg_source=_EPG_SOURCE, lan_mirror_url=_MIRROR_BASE)
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: profile)

    lan_calls = []
    https_calls = []

    def _fake_lan_open(url, *, headers=None, timeout=0):
        lan_calls.append((url, timeout))
        if failure_mode == "exception":
            raise OSError("LAN mirror down")
        return _FakeResponse(b"<html>not xmltv</html>")

    def _fake_urlopen(req, timeout=None, context=None):
        https_calls.append((getattr(req, "full_url", str(req)), timeout))
        return _FakeResponse(_make_xmltv())

    monkeypatch.setattr(flow_epg, "open_lan_mirror_url", _fake_lan_open)
    monkeypatch.setattr(flow_epg.urllib.request, "urlopen", _fake_urlopen)

    provider = flow_epg.FlowEPGProvider(strip_remote_icons=False)
    assert provider._download_epg_fallback(force=True) == profile / "epg.xml"
    assert len(lan_calls) == 1
    assert lan_calls[0][0] == _MIRROR_BASE + "/guide.xml"
    assert lan_calls[0][1] <= 4.0
    assert len(https_calls) == 1
    assert https_calls[0][0] == _EPG_SOURCE
    remaining = lan_mirror._MIRROR_FAIL_UNTIL - time.monotonic()
    assert 115.0 < remaining <= 121.0

    # Cooldown active: second forced EPG attempt goes straight to Gist.
    assert provider._download_epg_fallback(force=True) == profile / "epg.xml"
    assert len(lan_calls) == 1
    assert len(https_calls) == 2

    # refresh_settings must clear the mirror circuit breaker.
    provider.refresh_settings()
    assert lan_mirror.build_lan_mirror_url(_EPG_SOURCE) == _MIRROR_BASE + "/guide.xml"
    assert provider._download_epg_fallback(force=True) == profile / "epg.xml"
    assert len(lan_calls) == 2
    assert len(https_calls) == 3
