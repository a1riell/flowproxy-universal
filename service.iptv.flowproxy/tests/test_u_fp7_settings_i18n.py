"""U-FP-7 unit tests: settings.xml schema & 100% i18n parity across ES/EN strings.po and Python."""

from __future__ import annotations

import ast
from pathlib import Path
import re
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

from resources.lib.i18n import L, clear_i18n_cache

ADDON_ROOT = Path(__file__).resolve().parent.parent
SETTINGS_XML = ADDON_ROOT / "resources" / "settings.xml"
PO_ES = ADDON_ROOT / "resources" / "language" / "resource.language.es_es" / "strings.po"
PO_EN = ADDON_ROOT / "resources" / "language" / "resource.language.en_gb" / "strings.po"

_MSGCTXT_RE = re.compile(r'^msgctxt\s+"#(\d+)"')
_MSGID_RE = re.compile(r'^msgid\s+"(.*)"')
_MSGSTR_RE = re.compile(r'^msgstr\s+"(.*)"')


def _parse_po(path: Path) -> dict[int, tuple[str, str]]:
    entries: dict[int, tuple[str, str]] = {}
    cur_id = None
    cur_msgid = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        m_ctx = _MSGCTXT_RE.match(line)
        if m_ctx:
            cur_id = int(m_ctx.group(1))
            cur_msgid = ""
            continue
        m_id = _MSGID_RE.match(line)
        if m_id and cur_id is not None:
            cur_msgid = m_id.group(1)
            continue
        m_str = _MSGSTR_RE.match(line)
        if m_str and cur_id is not None:
            assert cur_id not in entries, f"Duplicate msgctxt #{cur_id} in {path.name}"
            entries[cur_id] = (cur_msgid, m_str.group(1))
            cur_id = None
    return entries


def _settings_label_ids() -> set[int]:
    root = ET.parse(str(SETTINGS_XML)).getroot()
    ids: set[int] = set()
    for elem in root.iter():
        lbl = elem.attrib.get("label")
        if lbl and lbl.isdigit():
            ids.add(int(lbl))
    return ids


def _python_l_call_ids() -> set[int]:
    ids: set[int] = set()
    for py_file in sorted(ADDON_ROOT.rglob("*.py")):
        if "tests" in py_file.parts or "__pycache__" in py_file.parts:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "L"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, int)
            ):
                ids.add(int(node.args[0].value))
    return ids


def test_settings_xml_valid_and_required_toggles_present():
    root = ET.parse(str(SETTINGS_XML)).getroot()
    assert root.tag == "settings"
    assert root.attrib.get("version") == "1"
    setting_ids = {s.attrib.get("id") for s in root.findall(".//setting")}
    expected = {
        "proxy_port",
        "device_profile_mode",
        "live_native_enabled",
        "magma_enabled",
        "prefer_fhd_wl",
        "local_logos_only",
        "cache_ttl_hours",
        "vault_source",
        "flow_credentials_source",
        "enable_epg",
        "epg_source",
        "disney_enabled",
        "disney_session_role",
        "disney_session_source",
        "disney_max_resolution",
        "disney_catalog_ttl_min",
        "disney_playing_refresh_sec",
        "auto_config_pvr",
        "pvr_m3u_refresh_mins",
        "wait_for_selector",
    }
    assert expected.issubset(setting_ids)

    disney_res = root.find(".//setting[@id='disney_max_resolution']")
    assert disney_res is not None
    opts = [(opt.attrib.get("label"), opt.text) for opt in disney_res.findall(".//option")]
    assert opts == [
        ("32022", "auto"),
        ("32149", "720p30"),
        ("32046", "720p"),
        ("32047", "1080p"),
    ]


def test_exact_po_parity_between_es_es_and_en_gb():
    es = _parse_po(PO_ES)
    en = _parse_po(PO_EN)
    assert len(es) >= 50
    assert set(es.keys()) == set(en.keys())
    for sid, (es_msgid, es_msgstr) in es.items():
        en_msgid, en_msgstr = en[sid]
        assert es_msgid == en_msgid and en_msgid != "", f"Mismatched msgid on #{sid}"
        assert es_msgstr != "", f"Missing Spanish translation msgstr on #{sid}"
        assert en_msgstr == "", f"en_gb msgstr on #{sid} must remain empty"


def test_every_settings_xml_and_python_l_id_exists_in_strings_po():
    po_ids = set(_parse_po(PO_ES).keys())
    missing_xml = _settings_label_ids() - po_ids
    missing_py = _python_l_call_ids() - po_ids
    assert not missing_xml, f"settings.xml label IDs missing from strings.po: {sorted(missing_xml)}"
    assert not missing_py, f"Python L() IDs missing from strings.po: {sorted(missing_py)}"


def test_i18n_fallback_outside_kodi_and_memoized_inside_kodi():
    clear_i18n_cache()
    assert L(32100, "Fallback Text") == "Fallback Text"

    fake_addon = MagicMock()
    fake_addon.getLocalizedString.return_value = "TV en Vivo (Todos los canales)"
    fake_mod = MagicMock()
    fake_mod.Addon.return_value = fake_addon

    with patch.dict("sys.modules", {"xbmcaddon": fake_mod}):
        clear_i18n_cache()
        assert L(32100, "Fallback") == "TV en Vivo (Todos los canales)"
        assert L(32100, "Fallback") == "TV en Vivo (Todos los canales)"
        assert fake_addon.getLocalizedString.call_count == 1
