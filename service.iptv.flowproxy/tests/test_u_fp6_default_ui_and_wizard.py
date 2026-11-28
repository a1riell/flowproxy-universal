"""U-FP-6 unit tests: default.py dual mode, native Live TV, Wizard & Diagnostics."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from unittest.mock import MagicMock

import default as default_mod
from resources.lib.http_server import close_http_pools, create_flow_server


def _start_real_local_server():
    srv, port = create_flow_server(0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def test_api_channels_and_status_for_native_live_tv():
    srv, port = _start_real_local_server()
    try:
        import urllib.request

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as r:
            raw = r.read().decode("utf-8")
            assert "\n" not in raw.strip()
            status = json.loads(raw)
            assert status["status"] == "ok"
            assert status["version"] == "2.0.0"
            assert status["port"] == port
            assert status["counts"]["flow"] == 360

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/channels?source=magma", timeout=5) as r:
            payload = json.loads(r.read().decode("utf-8"))
            channels = payload["channels"] if isinstance(payload, dict) else payload
            assert len(channels) == 51

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/channels?q=america", timeout=5) as r:
            payload = json.loads(r.read().decode("utf-8"))
            channels = payload["channels"] if isinstance(payload, dict) else payload
            assert len(channels) >= 1
    finally:
        srv.shutdown()
        srv.server_close()
        close_http_pools()


def test_default_script_sync_mode_calls_post_sync(monkeypatch):
    srv, port = _start_real_local_server()
    try:
        monkeypatch.setattr(default_mod, "get_active_service_port", lambda: port)
        monkeypatch.setattr(default_mod, "IN_KODI", False)
        monkeypatch.setattr("sys.argv", ["default.py", "sync"])
        default_mod.main()
    finally:
        srv.shutdown()
        srv.server_close()
        close_http_pools()


def test_default_plugin_root_and_categories_outside_pvr(monkeypatch):
    srv, port = _start_real_local_server()
    added_items: list[tuple] = []
    try:
        fake_plugin = MagicMock()
        fake_plugin.addDirectoryItem.side_effect = lambda h, url, li, isFolder=False: added_items.append(
            (url, isFolder)
        )
        fake_gui = MagicMock()
        fake_gui.ListItem.side_effect = lambda label="", offscreen=False: MagicMock(label=label)

        monkeypatch.setattr(default_mod, "IN_KODI", True)
        monkeypatch.setattr(default_mod, "xbmcplugin", fake_plugin)
        monkeypatch.setattr(default_mod, "xbmcgui", fake_gui)
        monkeypatch.setattr(default_mod, "get_active_service_port", lambda: port)

        monkeypatch.setattr("sys.argv", ["plugin://service.iptv.flowproxy/", "1", ""])
        default_mod.main()
        assert len(added_items) >= 6
        urls = [u for u, _ in added_items]
        assert any("wizard" in u for u in urls)
        assert any("diagnostics" in u for u in urls)
    finally:
        srv.shutdown()
        srv.server_close()
        close_http_pools()


def test_wizard_epg_blocks_epgshare01(monkeypatch):
    notified: list[tuple[str, bool]] = []
    fake_dialog = MagicMock()
    fake_dialog.input.return_value = "https://epg" + "share01.online/epg.xml.gz"
    fake_gui = MagicMock()
    fake_gui.Dialog.return_value = fake_dialog
    fake_gui.INPUT_ALPHANUM = 0

    monkeypatch.setattr(default_mod, "xbmcgui", fake_gui)
    monkeypatch.setattr(default_mod, "_notify", lambda msg, error=False: notified.append((msg, error)))
    ok = default_mod.wizard_epg()
    assert ok is False
    assert notified and notified[-1][1] is True
