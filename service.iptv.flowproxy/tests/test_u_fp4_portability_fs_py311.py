"""U-FP-3 & U-FP-4 unit tests: Multi-OS FS, Python 3.8-3.14 AST, Python 3.11 HTTP & dynamic ports."""

from __future__ import annotations

import ast
from pathlib import Path
import socket
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock

import pytest

from resources.lib.fs_utils import (
    atomic_replace_file,
    atomic_write_bytes,
    atomic_write_text,
    sanitize_filename,
    translate_special_path,
)
from resources.lib.http_server import FORBIDDEN_PORTS, create_flow_server
from resources.lib.kodi_views import apply_video_info, configure_live_inputstream
from resources.lib.utils import HttpKeepAlivePool, clear_active_port, get_active_service_port, publish_active_port

ADDON_ROOT = Path(__file__).resolve().parent.parent


def _production_py_files() -> list[Path]:
    return [
        p
        for p in sorted(ADDON_ROOT.rglob("*.py"))
        if "tests" not in p.parts and "__pycache__" not in p.parts
    ]


def test_ast_all_production_files_have_future_annotations():
    for py_file in _production_py_files():
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        has_future = any(
            isinstance(node, ast.ImportFrom)
            and node.module == "__future__"
            and any(alias.name == "annotations" for alias in node.names)
            for node in tree.body
        )
        assert has_future, f"{py_file.relative_to(ADDON_ROOT)} missing from __future__ import annotations"


def test_ast_zero_removeprefix_or_removesuffix_for_py38():
    for py_file in _production_py_files():
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("removeprefix", "removesuffix"):
                pytest.fail(f"{py_file.name}:{node.lineno} uses Python 3.9+ .{node.attr}()")


def test_ast_cancel_futures_guarded_by_typeerror_for_py38():
    for py_file in _production_py_files():
        text = py_file.read_text(encoding="utf-8")
        if "cancel_futures" in text:
            assert "except TypeError" in text, f"{py_file.name} uses cancel_futures without TypeError fallback"


def test_settings_xml_kodi19_no_type_text():
    root = ET.parse(str(ADDON_ROOT / "resources" / "settings.xml")).getroot()
    for node in root.findall(".//setting"):
        assert node.attrib.get("type") != "text", f"Setting {node.attrib.get('id')} uses Kodi 20+ type='text'"


def test_windows_ntfs_sanitize_filename():
    assert sanitize_filename("CON") == "_CON"
    assert sanitize_filename("aux.txt") == "_aux.txt"
    assert sanitize_filename('ESPN: Boca / River *HD*?.mp4  ..') == "ESPN Boca River HD .mp4"
    assert sanitize_filename("   ...   ", fallback="Canal") == "Canal"


def test_atomic_write_bytes_retries_on_windows_sharing_violation(tmp_path: Path, monkeypatch):
    import os as _os

    real_replace = _os.replace
    calls = {"n": 0}

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("Simulated Windows AV/NTFS sharing violation")
        return real_replace(src, dst)

    monkeypatch.setattr(_os, "replace", flaky_replace)
    target = tmp_path / "state.json"
    atomic_write_bytes(target, b'{"ok":true}', fsync=True, mode=0o600, retries=5, base_delay=0.001)
    assert calls["n"] == 3
    assert target.read_bytes() == b'{"ok":true}'


def test_atomic_write_text_and_replace_file(tmp_path: Path):
    src = tmp_path / "a.txt"
    dst = tmp_path / "b.txt"
    atomic_write_text(src, "hola mundo")
    atomic_replace_file(src, dst)
    assert dst.read_text(encoding="utf-8") == "hola mundo"
    assert not src.exists()


def test_translate_special_path_preserves_https_urls():
    url = "https://example.com/epg.xml.gz"
    assert str(translate_special_path(url)).startswith("https:")


def test_python311_http_response_read_never_passes_negative_one(monkeypatch):
    read_args: list[tuple] = []

    class FakeSock:
        def __init__(self):
            self.timeouts = []

        def settimeout(self, t):
            self.timeouts.append(t)

        def setsockopt(self, *args):
            pass

    class FakeResp:
        status = 200
        reason = "OK"
        will_close = False
        headers = {"Content-Type": "text/plain", "Connection": "keep-alive"}

        def getheaders(self):
            return [("Content-Type", "text/plain"), ("Connection", "keep-alive")]

        def getheader(self, name, default=None):
            for k, v in self.getheaders():
                if k.lower() == name.lower():
                    return v
            return default

        def read(self, *args):
            read_args.append(args)
            if args and args[0] is not None and args[0] < 0:
                raise AssertionError("Python 3.11 trap triggered: read(-1) called!")
            return b"payload-ok"

        def isclosed(self):
            return True

        def close(self):
            pass

    class FakeConn:
        def __init__(self, host, port, timeout=5.0, context=None):
            self.timeout = timeout
            self.sock = FakeSock()
            self.closed = False

        def request(self, method, path, body=None, headers=None):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            self.closed = True

    import http.client as _hc

    monkeypatch.setattr(_hc, "HTTPConnection", FakeConn)
    pool = HttpKeepAlivePool(max_hosts=4, max_per_host=2)
    try:
        r1 = pool.request("GET", "http://127.0.0.1:19999/test", timeout=3.5, max_bytes=-1)
        assert r1.body == b"payload-ok"
        assert read_args[-1] == ()

        # Second call reuses pooled connection and updates timeout on both conn and sock
        r2 = pool.request("GET", "http://127.0.0.1:19999/test2", timeout=7.25, max_bytes=None)
        assert r2.body == b"payload-ok"
        assert read_args[-1] == ()
    finally:
        pool.close()


def test_forbidden_ports_and_dynamic_port_fallback(tmp_path: Path, monkeypatch):
    for p in (8080, 9090, 9777, 18081, 18082, 18083, 18102):
        assert p in FORBIDDEN_PORTS

    # Occupy an arbitrary local port and verify create_flow_server falls back cleanly
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = blocker.getsockname()[1]
    try:
        srv, actual_port = create_flow_server(busy_port)
        try:
            assert actual_port != busy_port
            assert actual_port not in FORBIDDEN_PORTS
            monkeypatch.setattr("resources.lib.utils.get_addon_profile_dir", lambda addon_id="service.iptv.flowproxy": tmp_path)
            publish_active_port(actual_port, tier="high")
            assert get_active_service_port() == actual_port
            clear_active_port()
            assert not (tmp_path / "active_port.json").exists()
        finally:
            srv.server_close()
    finally:
        blocker.close()


def test_kodi_views_kodi19_vs_kodi21_manifest_type(monkeypatch):
    # Kodi 21: uses getVideoInfoTag() and omits deprecated manifest_type
    tag = MagicMock()
    item21 = MagicMock()
    item21.getVideoInfoTag.return_value = tag
    props21: dict[str, str] = {}
    item21.setProperty.side_effect = lambda k, v: props21.__setitem__(k, v)

    monkeypatch.setattr("resources.lib.kodi_views.kodi_major_version", lambda: 21)
    apply_video_info(item21, title="ESPN", genre="[18] DISNEY+")
    configure_live_inputstream(item21, manifest_kind="hls", max_bandwidth=8500000, max_resolution="1080p")
    tag.setTitle.assert_called_once_with("ESPN")
    assert "inputstream.adaptive.manifest_type" not in props21
    assert props21["inputstream.adaptive.chooser_bandwidth_max"] == "8500000"

    # Kodi 19: falls back to setInfo("video", ...) and sets manifest_type
    item19 = MagicMock()
    item19.getVideoInfoTag.side_effect = AttributeError("Kodi 19")
    props19: dict[str, str] = {}
    item19.setProperty.side_effect = lambda k, v: props19.__setitem__(k, v)
    monkeypatch.setattr("resources.lib.kodi_views.kodi_major_version", lambda: 19)
    apply_video_info(item19, title="TN HD")
    configure_live_inputstream(item19, manifest_kind="mpd", drm_legacy="org.w3.clearkey|abcd")
    item19.setInfo.assert_called_once()
    assert props19["inputstream.adaptive.manifest_type"] == "mpd"
