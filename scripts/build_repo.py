#!/usr/bin/env python3
"""Build static Kodi Repository & HTTPS File Manager index under repo/."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_XML_PATH = REPO_ROOT / "service.iptv.flowproxy" / "addon.xml"
DIST_DIR = REPO_ROOT / "dist"
KODI_REPO_DIR = REPO_ROOT / "repo"

REPO_ADDON_ID = "repository.iptv.flowproxy"
REPO_ADDON_VERSION = "2.0.0"
RAW_BASE = "https://raw.githubusercontent.com/a1riell/flowproxy-universal/main/repo"

REPO_ADDON_XML = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<addon id="{REPO_ADDON_ID}" name="Flow IPTV Universal Repository" version="{REPO_ADDON_VERSION}" provider-name="TVStack Universal">
    <extension point="xbmc.addon.repository" name="Flow IPTV Universal Repository">
        <dir>
            <info compressed="false">{RAW_BASE}/addons.xml</info>
            <checksum>{RAW_BASE}/addons.xml.md5</checksum>
            <datadir zip="true">{RAW_BASE}/</datadir>
        </dir>
    </extension>
    <extension point="xbmc.addon.metadata">
        <summary lang="en">Official repository for Flow IPTV Universal (service.iptv.flowproxy)</summary>
        <summary lang="es">Repositorio oficial de Flow IPTV Universal (service.iptv.flowproxy)</summary>
        <description lang="es">Instala y actualiza automáticamente Flow IPTV Universal (v2.0.0+) en Kodi 19-21.</description>
        <platform>all</platform>
    </extension>
</addon>
"""


def main() -> int:
    addon_root = ET.parse(str(ADDON_XML_PATH)).getroot()
    addon_id = str(addon_root.attrib["id"])
    addon_ver = str(addon_root.attrib["version"])
    addon_zip_src = DIST_DIR / f"{addon_id}-{addon_ver}.zip"
    if not addon_zip_src.is_file():
        raise FileNotFoundError(f"Run scripts/build_zip.py first: missing {addon_zip_src}")

    if KODI_REPO_DIR.exists():
        shutil.rmtree(KODI_REPO_DIR)
    (KODI_REPO_DIR / addon_id).mkdir(parents=True, exist_ok=True)
    (KODI_REPO_DIR / REPO_ADDON_ID).mkdir(parents=True, exist_ok=True)

    # Copy verified service.iptv.flowproxy-2.0.0.zip into repo/<addon_id>/
    addon_zip_dst = KODI_REPO_DIR / addon_id / addon_zip_src.name
    shutil.copy2(addon_zip_src, addon_zip_dst)
    (KODI_REPO_DIR / addon_id / "addon.xml").write_text(
        ADDON_XML_PATH.read_text(encoding="utf-8"), encoding="utf-8"
    )

    # Build repository.iptv.flowproxy-2.0.0.zip
    repo_zip_name = f"{REPO_ADDON_ID}-{REPO_ADDON_VERSION}.zip"
    repo_zip_dist = DIST_DIR / repo_zip_name
    with zipfile.ZipFile(repo_zip_dist, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{REPO_ADDON_ID}/addon.xml", REPO_ADDON_XML)
    shutil.copy2(repo_zip_dist, KODI_REPO_DIR / REPO_ADDON_ID / repo_zip_name)
    (KODI_REPO_DIR / REPO_ADDON_ID / "addon.xml").write_text(REPO_ADDON_XML, encoding="utf-8")

    # Generate addons.xml + addons.xml.md5
    addon_xml_body = ADDON_XML_PATH.read_text(encoding="utf-8")
    addon_xml_body = "\n".join(
        ln for ln in addon_xml_body.splitlines() if not ln.strip().startswith("<?xml")
    )
    repo_xml_body = "\n".join(
        ln for ln in REPO_ADDON_XML.splitlines() if not ln.strip().startswith("<?xml")
    )
    addons_xml = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<addons>\n{repo_xml_body}\n{addon_xml_body}\n</addons>\n'
    (KODI_REPO_DIR / "addons.xml").write_text(addons_xml, encoding="utf-8")
    md5_hex = hashlib.md5(addons_xml.encode("utf-8")).hexdigest()
    (KODI_REPO_DIR / "addons.xml.md5").write_text(md5_hex, encoding="utf-8")

    # Generate simple HTML directory index for Kodi File Manager HTTPS browsing (GitHub Pages)
    index_html = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Flow IPTV Universal Kodi Repo</title></head><body>\n"
        f"<a href='{REPO_ADDON_ID}/{repo_zip_name}'>{repo_zip_name}</a><br>\n"
        f"<a href='{addon_id}/{addon_zip_src.name}'>{addon_zip_src.name}</a>\n"
        "</body></html>\n"
    )
    (KODI_REPO_DIR / "index.html").write_text(index_html, encoding="utf-8")
    print(f"Kodi repo generated: {repo_zip_dist} (addons.xml.md5={md5_hex})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
