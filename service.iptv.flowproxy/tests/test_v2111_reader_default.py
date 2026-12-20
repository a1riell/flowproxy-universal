"""Regresión v2.1.11: snapshot_reader es el rol Disney+ por defecto.

Una instalación limpia (ajustes, fallbacks de runtime, asistente e importador)
debe arrancar como lector de snapshot y nunca rotar refresh_token salvo que
single_writer se elija explícitamente.
"""

from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock

import default as default_mod

ADDON_ROOT = Path(__file__).resolve().parent.parent
SETTINGS_XML = ADDON_ROOT / "resources" / "settings.xml"


def _session_doc(now: float = 1_800_000_000.0) -> dict:
    return {
        "access_token": "ACCESS_DEFAULT_READER_TEST",
        "refresh_token": "REFRESH_SHOULD_BE_STRIPPED",
        "expires_at": now + 3600,
        "expires": now + 3600,
        "token_generation": 3,
        "session_epoch": 1,
        "contract_name": "chrome_web",
        "profile_id": "perfil-default-reader",
    }


def test_settings_xml_defaults_to_snapshot_reader_and_reader_option_first():
    root = ET.parse(str(SETTINGS_XML)).getroot()
    node = root.find(".//setting[@id='disney_session_role']")
    assert node is not None
    assert node.attrib.get("default") == "snapshot_reader"
    child = node.find("default")
    assert child is not None and (child.text or "").strip() == "snapshot_reader"
    options = [opt.text for opt in node.findall(".//option")]
    assert options == ["snapshot_reader", "single_writer"]


def test_session_manager_default_and_invalid_role_fail_closed_to_snapshot_reader(tmp_path):
    from resources.lib.disney import session as sm

    default_mgr = sm.DisneySessionManager(session_path=tmp_path / "a.json")
    assert default_mgr.role == sm.SESSION_ROLE_SNAPSHOT_READER

    invalid_mgr = sm.DisneySessionManager(
        session_path=tmp_path / "b.json", role="rol-invalido"
    )
    assert invalid_mgr.role == sm.SESSION_ROLE_SNAPSHOT_READER


def test_import_session_from_source_defaults_to_snapshot_reader(tmp_path):
    from resources.lib.disney import session as sm

    source = tmp_path / "origen.json"
    source.write_text(json.dumps(_session_doc()), encoding="utf-8")
    data = sm.import_session_from_source(str(source), target_dir=tmp_path / "imported")
    assert "refresh_token" not in data
    assert data["coordinator_managed"] is True
    saved = json.loads((tmp_path / "imported" / "disney_session.json").read_text(encoding="utf-8"))
    assert "refresh_token" not in saved


def test_disney_resolver_empty_role_falls_back_to_snapshot_reader(monkeypatch):
    from resources.lib.disney import resolver as disney_resolver

    monkeypatch.setattr(
        disney_resolver,
        "get_addon_setting",
        lambda key, default="": "" if key == "disney_session_role" else default,
    )
    facade = disney_resolver.DisneyResolver()
    try:
        assert facade.session_manager.role == "snapshot_reader"
    finally:
        facade.close()


def test_wizard_disney_defaults_to_reader_and_strips_refresh_token(monkeypatch, tmp_path):
    from resources.lib.disney import session as disney_session

    source = tmp_path / "origen.json"
    source.write_text(json.dumps(_session_doc()), encoding="utf-8")

    saved_settings: dict[str, str] = {}
    synced: list[bool] = []
    notified: list[tuple[str, bool]] = []

    fake_dialog = MagicMock()
    fake_dialog.select.return_value = 0
    fake_gui = MagicMock()
    fake_gui.Dialog.return_value = fake_dialog

    monkeypatch.setattr(default_mod, "xbmcgui", fake_gui)
    monkeypatch.setattr(default_mod, "_pick_source", lambda heading: str(source))
    monkeypatch.setattr(disney_session, "get_addon_profile_dir", lambda: tmp_path / "profile")
    monkeypatch.setattr(
        default_mod,
        "_set_setting",
        lambda key, val: saved_settings.__setitem__(key, val) or True,
    )
    monkeypatch.setattr(default_mod, "post_sync", lambda: synced.append(True) or {"status": "ok"})
    monkeypatch.setattr(default_mod, "_notify", lambda msg, error=False: notified.append((msg, error)))

    assert default_mod.wizard_disney() is True
    labels = fake_dialog.select.call_args.args[1]
    assert labels[0] == "Lector de snapshot (no rota refresh_token)"
    assert labels[1] == "Escritor único (renueva sesión en este equipo)"
    assert saved_settings["disney_session_role"] == "snapshot_reader"
    assert "disney_session_source" not in saved_settings
    assert synced == [True]
    assert notified and notified[-1][1] is False
    saved = json.loads((tmp_path / "profile" / "disney_session.json").read_text(encoding="utf-8"))
    assert "refresh_token" not in saved
    assert saved["coordinator_managed"] is True
