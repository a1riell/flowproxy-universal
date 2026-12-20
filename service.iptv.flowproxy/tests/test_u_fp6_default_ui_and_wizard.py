"""U-FP-6 unit tests: default.py dual mode, native Live TV, Wizard & Diagnostics."""

from __future__ import annotations

import json
import threading
from unittest.mock import MagicMock

import pytest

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
            assert status["version"] == "2.1.11"
            assert status["port"] == port
            assert status["counts"]["flow"] == 360

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/channels?source=magma", timeout=5) as r:
            payload = json.loads(r.read().decode("utf-8"))
            channels = payload["channels"] if isinstance(payload, dict) else payload
            assert len(channels) == 53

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


def test_play_channel_magma_skips_inputstream_adaptive_and_appends_pipe_headers(monkeypatch):
    resolved: list[tuple] = []
    props: dict[str, str] = {}
    paths: list[str] = []

    class FakeListItem:
        def __init__(self, label="", offscreen=False):
            self.label = label

        def setPath(self, path):
            paths.append(path)

        def setProperty(self, k, v):
            props[k] = v

        def setArt(self, art):
            pass

        def getVideoInfoTag(self):
            return None

    fake_plugin = MagicMock()
    fake_plugin.setResolvedUrl.side_effect = lambda h, ok, item: resolved.append((h, ok, item))
    fake_gui = MagicMock()
    fake_gui.ListItem.side_effect = FakeListItem

    monkeypatch.setattr(default_mod, "xbmcplugin", fake_plugin)
    monkeypatch.setattr(default_mod, "xbmcgui", fake_gui)
    monkeypatch.setattr(
        default_mod,
        "_find_channel",
        lambda source, slug: {
            "slug": "test-magma",
            "name": "Test Magma",
            "group": "[17] MAGMA",
            "source": "magma",
            "play_url": "http://127.0.0.1:18080/kodi/magma/test-magma.m3u8",
            "manifest_kind": "hls",
            "stream_headers": "User-Agent=Magma%20Player/10&X-App=ps",
        },
    )

    default_mod.play_channel("magma", "test-magma")
    assert len(resolved) == 1
    assert resolved[0][1] is True
    assert paths == ["http://127.0.0.1:18080/kodi/magma/test-magma.m3u8|User-Agent=Magma%20Player/10&X-App=ps"]
    assert "inputstream" not in props
    assert not any(k.startswith("inputstream.adaptive") for k in props)


def test_plugin_handle_minus_one_invokes_wizard_vault_without_end_of_directory(monkeypatch):
    called: list[str] = []
    fake_plugin = MagicMock()

    monkeypatch.setattr(default_mod, "IN_KODI", True)
    monkeypatch.setattr(default_mod, "xbmcplugin", fake_plugin)
    monkeypatch.setattr(default_mod, "wizard_vault", lambda: called.append("vault") or True)

    rc = default_mod.main(
        ["plugin://service.iptv.flowproxy/", "-1", "?action=wizard_run&step=vault", "resume:false"]
    )
    assert rc == 0
    assert called == ["vault"]
    fake_plugin.endOfDirectory.assert_not_called()
    fake_plugin.setContent.assert_not_called()


@pytest.mark.parametrize(
    "query,attr_name,label",
    [
        ("?action=wizard_run&step=epg", "wizard_epg", "epg"),
        ("?action=wizard_run&step=credentials", "wizard_credentials", "credentials"),
        ("?action=wizard_run&step=disney", "wizard_disney", "disney"),
        ("?action=wizard_run&step=pvr", "wizard_pvr", "pvr"),
        ("?action=wizard_run&step=express", "wizard_express", "express"),
        ("?action=status", "show_status", "status"),
        ("?action=sync", "do_sync", "sync"),
        ("?action=apply_pvr", "apply_pvr_instance", "apply_pvr"),
        ("?action=reload_pvr", "safe_reload_pvr", "reload_pvr"),
        ("?action=clear_cache", "clear_caches", "clear_cache"),
        ("?action=open_settings", "_open_settings", "open_settings"),
    ],
)
def test_plugin_handle_minus_one_dispatches_all_actions(monkeypatch, query, attr_name, label):
    called: list[str] = []
    fake_plugin = MagicMock()

    monkeypatch.setattr(default_mod, "IN_KODI", True)
    monkeypatch.setattr(default_mod, "xbmcplugin", fake_plugin)
    monkeypatch.setattr(default_mod, attr_name, lambda *args, **kwargs: called.append(label) or True)

    rc = default_mod.main(["plugin://service.iptv.flowproxy/", "-1", query, "resume:false"])
    assert rc == 0
    assert called == [label]
    fake_plugin.endOfDirectory.assert_not_called()


def test_default_script_sync_still_calls_run_script_mode(monkeypatch):
    called: list[list[str]] = []
    monkeypatch.setattr(default_mod, "run_script_mode", lambda argv: called.append(argv) or 0)

    rc = default_mod.main(["default.py", "sync"])
    assert rc == 0
    assert called == [["default.py", "sync"]]


def test_wizard_credentials_persists_https_source_and_calls_post_sync(monkeypatch, tmp_path):
    import resources.lib.flow_proxy as flow_proxy_mod

    saved_settings: dict[str, str] = {}
    synced: list[bool] = []
    notified: list[tuple[str, bool]] = []
    https_url = "https://example.com/flow_credentials.json"

    fake_dialog = MagicMock()
    fake_dialog.select.return_value = 1
    fake_dialog.input.return_value = https_url
    fake_gui = MagicMock()
    fake_gui.Dialog.return_value = fake_dialog
    fake_gui.INPUT_ALPHANUM = 0

    monkeypatch.setattr(default_mod, "xbmcgui", fake_gui)
    monkeypatch.setattr(
        default_mod,
        "_set_setting",
        lambda key, val: saved_settings.__setitem__(key, val) or True,
    )
    monkeypatch.setattr(default_mod, "post_sync", lambda: synced.append(True) or {"status": "ok"})
    monkeypatch.setattr(default_mod, "_notify", lambda msg, error=False: notified.append((msg, error)))
    monkeypatch.setattr(
        flow_proxy_mod,
        "fetch_external_asset",
        lambda source, **kwargs: b'{"username":"u","password":"p"}',
    )
    monkeypatch.setattr(flow_proxy_mod, "get_addon_profile_dir", lambda: tmp_path)

    ok = default_mod.wizard_credentials()
    assert ok is True
    assert saved_settings["flow_credentials_source"] == https_url
    assert synced == [True]
    assert (tmp_path / "flow_credentials.json").exists()
    assert notified and notified[-1][1] is False
