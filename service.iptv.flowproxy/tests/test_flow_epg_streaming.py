"""Batería 1C — EPG oficial Flow: selección por mtime, streaming y resiliencia.

100 % offline.  El módulo bajo test se importa de forma diferida para que la
recolección de tests no dependa del estado de edición de ``resources/lib``.
"""

from __future__ import annotations

import gzip
import importlib
import os
import sys
import threading
import time
import xml.etree.ElementTree as ET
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


def _make_xmltv(min_bytes: int = 60_000) -> bytes:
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


class _FakeResponse:
    """ respuesta HTTP con ``read(size)`` limitado, como la stdlib. """

    def __init__(self, body, headers=None, chunked=True):
        self._body = body
        self._offset = 0
        self.headers = headers or {}
        self._chunked = chunked
        self.read_sizes = []

    def read(self, amount=-1):
        self.read_sizes.append(amount)
        if not self._chunked or amount is None or amount < 0:
            out, self._offset = self._body[self._offset:], len(self._body)
            return out
        out = self._body[self._offset:self._offset + amount]
        self._offset += len(out)
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def epg_env(monkeypatch, tmp_path):
    flow_epg = _m("resources.lib.flow_epg")
    profile = tmp_path / "profile"
    home = tmp_path / "home"
    profile.mkdir()
    home.mkdir()
    monkeypatch.setattr(flow_epg, "get_addon_profile_dir", lambda: profile)
    monkeypatch.setattr(flow_epg.Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda *a, **k: pytest.fail("red real prohibida en tests EPG"),
    )
    return SimpleNamespace(profile=profile, home=home, tmp=tmp_path)


def _provider(monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    provider = flow_epg.FlowEPGProvider()
    monkeypatch.setattr(provider, "_schedule_epg_refresh", lambda force=False: False)
    return provider


# ── Constantes del contrato ────────────────────────────────────────────────

def test_epg_contract_constants():
    flow_epg = _m("resources.lib.flow_epg")
    assert flow_epg.EPG_DOWNLOAD_CHUNK_SIZE == 16 * 1024
    assert flow_epg.EPG_RETRY_COOLDOWN_SECONDS == 120.0
    assert flow_epg.EPG_GZ_PREFER_LAG_SECONDS == 60.0
    assert flow_epg.MIN_EPG_BYTES == 50_000


# ── Prioridad por st_mtime / preferencia .gz ───────────────────────────────

def test_find_external_epg_prefers_newer_gz(epg_env):
    xml = epg_env.profile / "epg.xml"
    gz = epg_env.profile / "epg.xml.gz"
    xml.write_bytes(b"<tv>" + b"x" * 2000 + b"</tv>")
    gz.write_bytes(b"\x1f\x8b" + b"z" * 1500)
    os.utime(xml, (1000.0, 1000.0))
    os.utime(gz, (2000.0, 2000.0))
    provider = _m("resources.lib.flow_epg").FlowEPGProvider()
    assert provider._find_external_epg() == gz


def test_find_external_epg_prefers_newer_xml_after_60s(epg_env):
    flow_epg = _m("resources.lib.flow_epg")
    xml = epg_env.profile / "epg.xml"
    gz = epg_env.profile / "epg.xml.gz"
    xml.write_bytes(b"<tv>" + b"x" * 2000 + b"</tv>")
    gz.write_bytes(b"\x1f\x8b" + b"z" * 1500)
    os.utime(gz, (1000.0, 1000.0))
    os.utime(xml, (1061.0, 1061.0))  # xml 61 s más reciente
    assert flow_epg.FlowEPGProvider()._find_external_epg() == xml


def test_find_external_epg_gz_wins_within_60s_lag(epg_env):
    flow_epg = _m("resources.lib.flow_epg")
    xml = epg_env.profile / "epg.xml"
    gz = epg_env.profile / "epg.xml.gz"
    xml.write_bytes(b"<tv>" + b"x" * 2000 + b"</tv>")
    gz.write_bytes(b"\x1f\x8b" + b"z" * 1500)
    os.utime(xml, (1000.0, 1000.0))
    os.utime(gz, (1050.0, 1050.0))  # sólo 50 s de diferencia
    assert flow_epg.FlowEPGProvider()._find_external_epg() == gz


def test_find_external_epg_newest_in_flow_cache_wins(epg_env):
    flow_epg = _m("resources.lib.flow_epg")
    cache = epg_env.home / ".flow_cache"
    cache.mkdir()
    local = epg_env.profile / "epg.xml"
    remote = cache / "epg.xml.gz"
    local.write_bytes(b"<tv>" + b"x" * 2000 + b"</tv>")
    remote.write_bytes(b"\x1f\x8b" + b"z" * 1500)
    os.utime(local, (1000.0, 1000.0))
    os.utime(remote, (2000.0, 2000.0))
    assert flow_epg.FlowEPGProvider()._find_external_epg() == remote


def test_find_external_epg_ignores_tiny_files(epg_env):
    flow_epg = _m("resources.lib.flow_epg")
    tiny = epg_env.profile / "epg.xml"
    tiny.write_bytes(b"<tv/>")
    os.utime(tiny, (9000.0, 9000.0))
    assert flow_epg.FlowEPGProvider()._find_external_epg() is None


def test_custom_local_epg_source_has_priority(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    custom = epg_env.tmp / "custom.xml"
    custom.write_bytes(b"<tv>" + b"z" * 2000 + b"</tv>")
    os.utime(custom, (500.0, 500.0))
    monkeypatch.setattr(flow_epg, "get_addon_setting", lambda key, default="": str(custom) if key == "epg_source" else default)
    provider = flow_epg.FlowEPGProvider()
    assert provider._find_external_epg() == custom


# ── Validación de fuente ───────────────────────────────────────────────────

def test_forbidden_epg_source_is_rejected(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    forbidden = "epg" + "share01"  # token prohibido construido dinámicamente
    monkeypatch.setattr(flow_epg, "get_addon_setting", lambda key, default="": forbidden if key == "epg_source" else default)
    with pytest.raises(ValueError):
        flow_epg.FlowEPGProvider()


def test_https_epg_source_is_accepted(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    monkeypatch.setattr(
        flow_epg,
        "get_addon_setting",
        lambda key, default="": "https://epg.example.invalid/guide.xml" if key == "epg_source" else default,
    )
    provider = flow_epg.FlowEPGProvider()
    assert provider.epg_source.startswith("https://")


# ── XMLTV sintético de respaldo ────────────────────────────────────────────

def test_synthetic_xmltv_is_valid_and_has_channels(epg_env, monkeypatch):
    provider = _provider(monkeypatch)
    data, etag, mtime = provider.get_epg_data(compressed=False)
    root = ET.fromstring(data)
    assert root.tag == "tv"
    assert len(root.findall("channel")) > 0
    assert all(prog.find("title") is not None for prog in root.findall("programme"))
    assert etag.startswith('"syn-')
    assert mtime > 0


def test_synthetic_xmltv_compressed_is_gzip(epg_env, monkeypatch):
    provider = _provider(monkeypatch)
    data, etag, _ = provider.get_epg_data(compressed=True)
    assert data[:2] == b"\x1f\x8b"
    assert ET.fromstring(gzip.decompress(data)).tag == "tv"
    assert etag.endswith('-gz"')


def test_get_epg_stream_uses_disk_path_without_loading_ram(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    payload = _make_xmltv()
    path = epg_env.profile / "epg.xml"
    path.write_bytes(payload)
    provider = _provider(monkeypatch)
    ext_path, data, etag, mtime, is_gz = provider.get_epg_stream()
    assert ext_path == path
    assert data is None  # streaming desde archivo, sin buffer en RAM
    assert etag and mtime > 0 and is_gz is False


def test_stale_disk_triggers_background_refresh(epg_env, monkeypatch):
    provider = _m("resources.lib.flow_epg").FlowEPGProvider()
    calls = []
    monkeypatch.setattr(provider, "_schedule_epg_refresh", lambda force=False: calls.append(force) or True)
    path = epg_env.profile / "epg.xml"
    path.write_bytes(_make_xmltv())
    old = time.time() - 13 * 3600
    os.utime(path, (old, old))
    provider.get_epg_data()
    assert calls == [False]


def test_fresh_disk_does_not_trigger_refresh(epg_env, monkeypatch):
    provider = _m("resources.lib.flow_epg").FlowEPGProvider()
    calls = []
    monkeypatch.setattr(provider, "_schedule_epg_refresh", lambda force=False: calls.append(force) or True)
    path = epg_env.profile / "epg.xml"
    path.write_bytes(_make_xmltv())
    os.utime(path, (time.time() - 60.0, time.time() - 60.0))
    provider.get_epg_data()
    assert calls == []


def test_disabled_epg_returns_empty(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    monkeypatch.setattr(flow_epg, "get_addon_setting", lambda key, default="": "false" if key == "enable_epg" else default)
    provider = flow_epg.FlowEPGProvider()
    assert provider.get_epg_data() == (b"", '"disabled"', 0.0)


# ── Descarga streaming y validación ────────────────────────────────────────

def _patch_urlopen(monkeypatch, response):
    flow_epg = _m("resources.lib.flow_epg")
    monkeypatch.setattr(flow_epg.urllib.request, "urlopen", lambda req, timeout=None, context=None: response)


@pytest.mark.parametrize("mode", ["plain", "gzip_header", "gzip_magic"])
def test_download_streams_in_16kb_chunks_and_writes_both_files(epg_env, monkeypatch, mode):
    flow_epg = _m("resources.lib.flow_epg")
    xml = _make_xmltv(70_000)
    if mode == "plain":
        wire, headers = xml, {"Content-Type": "application/xml"}
    else:
        wire, headers = gzip.compress(xml, compresslevel=6), (
            {"Content-Encoding": "gzip"} if mode == "gzip_header" else {}
        )
    resp = _FakeResponse(wire, headers)
    _patch_urlopen(monkeypatch, resp)

    provider = flow_epg.FlowEPGProvider()
    provider._cached_xml = b"viejo"
    result = provider._download_epg_fallback(force=True)
    assert result == epg_env.profile / "epg.xml"
    assert (epg_env.profile / "epg.xml").read_bytes() == xml
    assert gzip.decompress((epg_env.profile / "epg.xml.gz").read_bytes()) == xml
    assert all(size == flow_epg.EPG_DOWNLOAD_CHUNK_SIZE for size in resp.read_sizes)
    assert provider._cached_xml is None  # caché invalidada
    assert not list(epg_env.profile.glob(".*.tmp-*"))


def test_download_rejects_undersized_but_valid_xml(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    _patch_urlopen(monkeypatch, _FakeResponse(b"<tv><channel id='x'/></tv>"))
    provider = flow_epg.FlowEPGProvider()
    assert provider._download_epg_fallback(force=True) is None
    assert not (epg_env.profile / "epg.xml").exists()


def test_download_rejects_large_but_incomplete_xml(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    bad = b"<html>" + b"error" * 20_000  # >50 KB pero sin <tv> ni </tv>
    _patch_urlopen(monkeypatch, _FakeResponse(bad))
    provider = flow_epg.FlowEPGProvider()
    assert provider._download_epg_fallback(force=True) is None
    assert not (epg_env.profile / "epg.xml").exists()


def test_download_rejects_corrupt_gzip(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    _patch_urlopen(monkeypatch, _FakeResponse(b"\x1f\x8b\x08\x00" + "stream-corrupt-o".encode("ascii")))
    provider = flow_epg.FlowEPGProvider()
    assert provider._download_epg_fallback(force=True) is None
    assert not (epg_env.profile / "epg.xml").exists()


def test_download_cooldown_120s_and_force(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    clock = [1000.0]
    monkeypatch.setattr(flow_epg.time, "monotonic", lambda: clock[0])
    attempts = []
    monkeypatch.setattr(
        flow_epg.urllib.request,
        "urlopen",
        lambda req, timeout=None, context=None: (
            attempts.append(clock[0]) or _FakeResponse(_make_xmltv())
        ),
    )
    provider = flow_epg.FlowEPGProvider()
    assert provider._download_epg_fallback(force=True) is not None
    clock[0] += 119.0
    assert provider._download_epg_fallback(force=False) is None
    assert len(attempts) == 1
    assert provider._download_epg_fallback(force=True) is not None
    assert len(attempts) == 2
    clock[0] += 121.0
    assert provider._download_epg_fallback(force=False) is not None
    assert len(attempts) == 3


def test_schedule_refresh_is_single_flight(epg_env, monkeypatch):
    flow_epg = _m("resources.lib.flow_epg")
    provider = flow_epg.FlowEPGProvider()
    entered, release = threading.Event(), threading.Event()
    calls = []

    def _slow(force=False):
        calls.append(force)
        entered.set()
        assert release.wait(timeout=3.0)
        return None

    monkeypatch.setattr(provider, "_download_epg_fallback", _slow)
    assert provider._schedule_epg_refresh() is True
    assert entered.wait(timeout=3.0)
    assert provider._schedule_epg_refresh() is False
    assert provider._schedule_epg_refresh(force=True) is False
    release.set()
    deadline = time.monotonic() + 3.0
    while provider._refresh_in_flight and time.monotonic() < deadline:
        time.sleep(0.01)
    assert calls == [False]
    assert provider._schedule_epg_refresh() is True
    release.set()
