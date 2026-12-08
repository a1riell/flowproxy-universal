"""U-FP-2 unit tests: Conflict-free PVR provisioning alongside Xuper TV & user lists."""

from __future__ import annotations

from pathlib import Path
import re
import time
import xml.etree.ElementTree as ET

from resources.lib.pvr_provision import (
    FLOW_INSTANCE_NAME,
    XUPER_INSTANCE_NAME,
    is_owned_by_flow,
    provision_pvr,
)

# Exact predicate used by xuper-universal/plugin.video.xuper/resources/lib/pvr_provision.py
_XUPER_M3U_RE = re.compile(r"^https?://127\.0\.0\.1:\d+/playlist\.m3u8?$")


def _xuper_is_owned_by_xuper(xml_path: Path) -> bool:
    if not xml_path.is_file():
        return False
    root = ET.parse(str(xml_path)).getroot()
    vals = {
        str(n.attrib.get("id")): str(n.text or "").strip()
        for n in root.findall(".//setting")
        if n.attrib.get("id")
    }
    if vals.get("kodi_addon_instance_name", "") == XUPER_INSTANCE_NAME:
        return True
    if _XUPER_M3U_RE.match(vals.get("m3uUrl", "")) and vals.get(
        "kodi_addon_instance_name", ""
    ) in ("", XUPER_INSTANCE_NAME):
        return True
    return False


def _write_instance_xml(path: Path, name: str, m3u_url: str) -> None:
    root = ET.Element("settings", version="2")
    ET.SubElement(root, "setting", id="kodi_addon_instance_name").text = name
    ET.SubElement(root, "setting", id="m3uPathType").text = "1"
    ET.SubElement(root, "setting", id="m3uUrl").text = m3u_url
    path.write_text(ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n", encoding="utf-8")


def _read_settings_map(path: Path) -> dict[str, str]:
    root = ET.parse(str(path)).getroot()
    return {
        str(n.attrib.get("id")): str(n.text or "").strip()
        for n in root.findall(".//setting")
        if n.attrib.get("id")
    }


def test_empty_dir_creates_instance_1_with_flow_iptv_name(tmp_path: Path):
    res = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res.changed is True
    assert res.created is True
    assert res.instance_file == "instance-settings-1.xml"
    xml_path = tmp_path / "instance-settings-1.xml"
    assert xml_path.is_file()
    vals = _read_settings_map(xml_path)
    assert vals["kodi_addon_instance_enabled"] == "true"
    assert vals["kodi_addon_instance_name"] == "Flow IPTV"
    assert vals["m3uUrl"] == "http://127.0.0.1:18080/playlist.m3u"
    assert vals["epgUrl"] == "http://127.0.0.1:18080/epg.xml.gz"
    assert vals["m3uRefreshMode"] == "0"


def test_never_touches_xuper_tv_or_unnamed_loopback_instance(tmp_path: Path):
    # Slot 1: Xuper TV, Slot 2: unnamed loopback (which Xuper claims!), Slot 3: User IPTV
    _write_instance_xml(tmp_path / "instance-settings-1.xml", "Xuper TV", "http://127.0.0.1:18082/playlist.m3u")
    _write_instance_xml(tmp_path / "instance-settings-2.xml", "", "http://127.0.0.1:18082/playlist.m3u")
    _write_instance_xml(tmp_path / "instance-settings-3.xml", "Mi Lista Personal", "https://example.com/tv.m3u")

    before_1 = (tmp_path / "instance-settings-1.xml").read_text(encoding="utf-8")
    before_2 = (tmp_path / "instance-settings-2.xml").read_text(encoding="utf-8")
    before_3 = (tmp_path / "instance-settings-3.xml").read_text(encoding="utf-8")

    assert is_owned_by_flow(tmp_path / "instance-settings-1.xml") is False
    assert is_owned_by_flow(tmp_path / "instance-settings-2.xml") is False
    assert is_owned_by_flow(tmp_path / "instance-settings-3.xml") is False

    res = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res.created is True
    assert res.instance_file == "instance-settings-4.xml"
    assert (tmp_path / "instance-settings-1.xml").read_text(encoding="utf-8") == before_1
    assert (tmp_path / "instance-settings-2.xml").read_text(encoding="utf-8") == before_2
    assert (tmp_path / "instance-settings-3.xml").read_text(encoding="utf-8") == before_3
    assert is_owned_by_flow(tmp_path / "instance-settings-4.xml") is True


def test_flow_instance_is_never_claimed_by_xuper_predicate(tmp_path: Path):
    res = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    flow_xml = tmp_path / str(res.instance_file)
    assert is_owned_by_flow(flow_xml) is True
    assert _xuper_is_owned_by_xuper(flow_xml) is False


def test_update_in_place_and_strict_mtime_idempotency(tmp_path: Path):
    res1 = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    xml_path = tmp_path / str(res1.instance_file)
    mtime_1 = xml_path.stat().st_mtime_ns

    time.sleep(0.02)
    res2 = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res2.changed is False
    assert res2.created is False
    assert xml_path.stat().st_mtime_ns == mtime_1

    # Dynamic port change updates in-place and preserves kodi_addon_instance_name="Flow IPTV"
    res3 = provision_pvr(18110, settings_dir=tmp_path, kodi_major=21)
    assert res3.changed is True
    assert res3.created is False
    assert res3.instance_file == "instance-settings-1.xml"
    vals = _read_settings_map(xml_path)
    assert vals["kodi_addon_instance_name"] == FLOW_INSTANCE_NAME
    assert vals["m3uUrl"] == "http://127.0.0.1:18110/playlist.m3u"
    assert vals["epgUrl"] == "http://127.0.0.1:18110/epg.xml.gz"
    assert vals["useInputstreamAdaptiveforHls"] == "false"


def test_disney_auto_refresh_toggles_m3u_refresh_mode(tmp_path: Path):
    provision_pvr(
        18080,
        disney_auto_refresh=True,
        refresh_interval_mins=15,
        settings_dir=tmp_path,
        kodi_major=21,
    )
    vals_on = _read_settings_map(tmp_path / "instance-settings-1.xml")
    assert vals_on["m3uRefreshMode"] == "1"
    assert vals_on["m3uRefreshIntervalMins"] == "15"

    provision_pvr(
        18080,
        disney_auto_refresh=False,
        settings_dir=tmp_path,
        kodi_major=21,
    )
    vals_off = _read_settings_map(tmp_path / "instance-settings-1.xml")
    assert vals_off["m3uRefreshMode"] == "0"


def test_kodi19_legacy_settings_foreign_vs_owned(tmp_path: Path):
    legacy = tmp_path / "settings.xml"
    _write_instance_xml(legacy, "Xuper TV", "http://127.0.0.1:18082/playlist.m3u")
    res_foreign = provision_pvr(18080, settings_dir=tmp_path, kodi_major=19)
    assert res_foreign.changed is False
    assert res_foreign.skipped_reason == "kodi19_foreign_settings"

    _write_instance_xml(legacy, "Flow IPTV", "http://127.0.0.1:18080/playlist.m3u")
    res_owned = provision_pvr(18112, settings_dir=tmp_path, kodi_major=19)
    assert res_owned.changed is True
    assert res_owned.instance_file == "settings.xml"
    assert _read_settings_map(legacy)["m3uUrl"] == "http://127.0.0.1:18112/playlist.m3u"


def test_pvr_missing_when_in_kodi(monkeypatch):
    import resources.lib.pvr_provision as pvr_mod

    monkeypatch.setattr(pvr_mod, "is_in_kodi", lambda: True)
    monkeypatch.setattr(pvr_mod, "is_addon_installed", lambda addon_id: False)
    res = provision_pvr(18080, settings_dir=None, kodi_major=21)
    assert res.changed is False
    assert res.skipped_reason == "pvr_missing"


def test_provision_sets_kodi_addon_instance_enabled_true(tmp_path: Path):
    xml_path = tmp_path / "instance-settings-1.xml"
    _write_instance_xml(xml_path, FLOW_INSTANCE_NAME, "http://127.0.0.1:18080/playlist.m3u")
    res = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res.changed is True
    assert res.created is False
    vals = _read_settings_map(xml_path)
    assert vals["kodi_addon_instance_enabled"] == "true"

    res_again = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res_again.changed is False
    assert res_again.reload_needed is False


def test_provision_reload_needed_semantics(tmp_path: Path):
    # 1) Clean creation -> reload_needed=True
    res_new = provision_pvr(18080, settings_dir=tmp_path, kodi_major=21)
    assert res_new.created is True
    assert res_new.reload_needed is True

    xml_path = tmp_path / "instance-settings-1.xml"

    # 2) Changing m3uRefreshIntervalMins / m3uRefreshMode -> changed=True, reload_needed=False
    res_refresh = provision_pvr(
        18080, disney_auto_refresh=True, refresh_interval_mins=60, settings_dir=tmp_path, kodi_major=21
    )
    assert res_refresh.changed is True
    assert res_refresh.created is False
    assert res_refresh.reload_needed is False

    # 3) Normalizing absent kodi_addon_instance_enabled or default="true" attr -> changed=True, reload_needed=False
    xml_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<settings version="2">\n'
        '  <setting id="kodi_addon_instance_name">Flow IPTV</setting>\n'
        '  <setting id="m3uPathType" default="true">1</setting>\n'
        '  <setting id="m3uUrl">http://127.0.0.1:18080/playlist.m3u</setting>\n'
        '  <setting id="m3uCache" default="true">true</setting>\n'
        '  <setting id="m3uRefreshMode">1</setting>\n'
        '  <setting id="m3uRefreshIntervalMins">60</setting>\n'
        '  <setting id="useInputstreamAdaptiveforHls">false</setting>\n'
        '  <setting id="logoPathType">0</setting>\n'
        '  <setting id="logoFromEpg">0</setting>\n'
        '  <setting id="useLogosLocalPathOnly">false</setting>\n'
        '  <setting id="epgPathType" default="true">1</setting>\n'
        '  <setting id="epgUrl">http://127.0.0.1:18080/epg.xml.gz</setting>\n'
        '  <setting id="epgCache">true</setting>\n'
        '</settings>\n',
        encoding="utf-8",
    )
    res_norm = provision_pvr(
        18080, disney_auto_refresh=True, refresh_interval_mins=60, settings_dir=tmp_path, kodi_major=21
    )
    assert res_norm.changed is True
    assert res_norm.created is False
    assert res_norm.reload_needed is False

    # 4) kodi_addon_instance_enabled "false" -> "true" -> reload_needed=True
    root = ET.parse(str(xml_path)).getroot()
    root.find(".//setting[@id='kodi_addon_instance_enabled']").text = "false"
    xml_path.write_text(ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n", encoding="utf-8")
    res_reenable = provision_pvr(
        18080, disney_auto_refresh=True, refresh_interval_mins=60, settings_dir=tmp_path, kodi_major=21
    )
    assert res_reenable.changed is True
    assert res_reenable.reload_needed is True

    # 5) Port change (m3uUrl / epgUrl) -> reload_needed=True
    res_port = provision_pvr(
        18111, disney_auto_refresh=True, refresh_interval_mins=60, settings_dir=tmp_path, kodi_major=21
    )
    assert res_port.changed is True
    assert res_port.reload_needed is True

    # 6) Disabling EPG (epgPathType 1 -> 0) -> reload_needed=True
    res_epg_off = provision_pvr(
        18111, enable_epg=False, disney_auto_refresh=True, refresh_interval_mins=60, settings_dir=tmp_path, kodi_major=21
    )
    assert res_epg_off.changed is True
    assert res_epg_off.reload_needed is True
