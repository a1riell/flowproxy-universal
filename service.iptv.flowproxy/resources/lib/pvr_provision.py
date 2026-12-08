from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time
import xml.etree.ElementTree as ET
from typing import Dict, Optional, Tuple

try:
    from .fs_utils import atomic_write_text, get_kodi_userdata_dir, kodi_major_version
    from .kodi_rpc import is_addon_installed, is_in_kodi
except ImportError:
    from resources.lib.fs_utils import atomic_write_text, get_kodi_userdata_dir, kodi_major_version
    from resources.lib.kodi_rpc import is_addon_installed, is_in_kodi

FLOW_INSTANCE_NAME = "Flow IPTV"
XUPER_INSTANCE_NAME = "Xuper TV"
_INSTANCE_RE = re.compile(r"^instance-settings-(\d+)\.xml$")
_RELOAD_SETTING_IDS = frozenset({"m3uUrl", "m3uPathType", "epgUrl", "epgPathType"})


@dataclass(frozen=True)
class ProvisionResult:
    changed: bool
    instance_file: Optional[str]
    created: bool
    skipped_reason: Optional[str] = None
    reload_needed: bool = False


@contextmanager
def _lock(path: Path, timeout: float = 3.0):
    """Lock interproceso best-effort con deadline (nunca bloquea infinito).

    Usa ``LOCK_EX | LOCK_NB`` en un bucle corto. Si el deadline expira se
    continúa sin lock para no colgar el arranque/apagado del servicio.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(str(path), "a+b")
    locked_win = False
    locked_posix = False
    deadline = time.monotonic() + max(0.0, float(timeout))
    try:
        try:
            import fcntl
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked_posix = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.05)
        except ImportError:
            try:
                import msvcrt
                while time.monotonic() < deadline:
                    try:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        locked_win = True
                        break
                    except OSError:
                        time.sleep(0.1)
            except ImportError:
                pass
        yield
    finally:
        if locked_posix:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
        if locked_win:
            try:
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except (ImportError, OSError):
                pass
        handle.close()


def _values(path: Path) -> Dict[str, str]:
    root = ET.parse(str(path)).getroot()
    return {str(n.attrib.get("id")): str(n.text or "").strip() for n in root.findall(".//setting") if n.attrib.get("id")}


def is_owned_by_flow(xml_path: Path) -> bool:
    try: return xml_path.is_file() and _values(Path(xml_path)).get("kodi_addon_instance_name") == FLOW_INSTANCE_NAME
    except (OSError, ET.ParseError): return False


def _desired(port: int, enable_epg: bool, auto: bool, interval: int) -> Dict[str, str]:
    out = {"kodi_addon_instance_enabled": "true", "kodi_addon_instance_name": FLOW_INSTANCE_NAME, "m3uPathType": "1", "m3uUrl": "http://127.0.0.1:%d/playlist.m3u" % int(port), "m3uCache": "true", "m3uRefreshMode": "1" if auto else "0", "useInputstreamAdaptiveforHls": "false", "logoPathType": "0", "logoFromEpg": "0", "useLogosLocalPathOnly": "false"}
    if auto: out["m3uRefreshIntervalMins"] = str(max(5, int(interval)))
    if enable_epg: out.update({"epgPathType": "1", "epgUrl": "http://127.0.0.1:%d/epg.xml.gz" % int(port), "epgCache": "true"})
    else: out["epgPathType"] = "0"
    return out


def _update(path: Path, desired: Dict[str, str]) -> Tuple[bool, bool]:
    tree = ET.parse(str(path)); root = tree.getroot(); changed = False; reload_needed = False
    for sid, value in desired.items():
        node = root.find(".//setting[@id='%s']" % sid)
        if node is None:
            node = ET.SubElement(root, "setting", id=sid); node.text = value; changed = True
            if sid in _RELOAD_SETTING_IDS:
                reload_needed = True
        else:
            old_text = (node.text or "").strip()
            had_default = node.attrib.pop("default", None) is not None
            if (node.text or "") != value or had_default:
                node.text = value; changed = True
            if sid in _RELOAD_SETTING_IDS and old_text != value:
                reload_needed = True
            elif sid == "kodi_addon_instance_enabled" and old_text.lower() == "false" and value == "true":
                reload_needed = True
    if changed:
        try: ET.indent(tree, space="  ")
        except AttributeError: pass
        atomic_write_text(path, ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n")
    return changed, reload_needed


def _new(desired: Dict[str, str]) -> str:
    root = ET.Element("settings", version="2")
    for sid, value in desired.items(): ET.SubElement(root, "setting", id=sid).text = value
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def provision_pvr(port: int = 18080, *, enable_epg: bool = True, disney_auto_refresh: bool = False, refresh_interval_mins: int = 120, settings_dir: Optional[Path] = None, kodi_major: Optional[int] = None) -> ProvisionResult:
    if settings_dir is None and is_in_kodi() and not is_addon_installed("pvr.iptvsimple"):
        return ProvisionResult(False, None, False, skipped_reason="pvr_missing")
    directory = Path(settings_dir) if settings_dir else get_kodi_userdata_dir() / "addon_data" / "pvr.iptvsimple"
    if directory.name == "addon_data": directory = directory / "pvr.iptvsimple"
    directory.mkdir(parents=True, exist_ok=True); desired = _desired(port, enable_epg, disney_auto_refresh, refresh_interval_mins)
    with _lock(directory / ".pvr_provision.lock"):
        major = kodi_major if kodi_major is not None else kodi_major_version()
        files = {int(m.group(1)): p for p in directory.iterdir() if p.is_file() and (m := _INSTANCE_RE.match(p.name))}
        if major == 19 and not files:
            path = directory / "settings.xml"
            if path.exists() and not is_owned_by_flow(path): return ProvisionResult(False, None, False, "kodi19_foreign_settings")
            if path.exists():
                changed, reload_needed = _update(path, desired)
                return ProvisionResult(changed, path.name, False, reload_needed=reload_needed)
            atomic_write_text(path, _new(desired)); return ProvisionResult(True, path.name, True, reload_needed=True)
        for idx in sorted(files):
            if is_owned_by_flow(files[idx]):
                changed, reload_needed = _update(files[idx], desired)
                return ProvisionResult(changed, files[idx].name, False, reload_needed=reload_needed)
        idx = 1
        while idx in files: idx += 1
        path = directory / ("instance-settings-%d.xml" % idx); atomic_write_text(path, _new(desired)); return ProvisionResult(True, path.name, True, reload_needed=True)
