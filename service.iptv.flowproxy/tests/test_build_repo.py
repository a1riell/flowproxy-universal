"""Unit tests for scripts/build_repo.py generation, SHA-256 integrity, and --verify."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BUILD_REPO_PATH = REPO_ROOT / "scripts" / "build_repo.py"


def _load_build_repo():
    spec = importlib.util.spec_from_file_location("build_repo", str(BUILD_REPO_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _prepare_fixture(tmp_path: Path, version: str = "2.1.12"):
    addon_dir = tmp_path / "service.iptv.flowproxy"
    addon_dir.mkdir(parents=True)
    addon_xml = addon_dir / "addon.xml"
    addon_xml.write_text(
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f'<addon id="service.iptv.flowproxy" name="Flow IPTV Universal" version="{version}" provider-name="TVStack Universal">\n'
        f'    <requires><import addon="xbmc.python" version="3.0.0"/></requires>\n'
        f'</addon>\n',
        encoding="utf-8",
    )
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir(parents=True)
    zip_path = dist_dir / f"service.iptv.flowproxy-{version}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("service.iptv.flowproxy/addon.xml", addon_xml.read_text(encoding="utf-8"))
    kodi_repo_dir = tmp_path / "repo"
    return addon_xml, dist_dir, kodi_repo_dir, zip_path


def test_build_repo_generates_kodi21_sha256_and_passes_verify(tmp_path):
    mod = _load_build_repo()
    addon_xml, dist_dir, kodi_repo_dir, addon_zip = _prepare_fixture(tmp_path, version="2.1.12")
    custom_base = "https://example.invalid/custom/repo/"

    info = mod.build_repo(
        addon_xml_path=addon_xml,
        dist_dir=dist_dir,
        kodi_repo_dir=kodi_repo_dir,
        base_url=custom_base,
    )
    assert info["addon_version"] == "2.1.12"
    assert info["base_url"] == "https://example.invalid/custom/repo"
    assert mod.REPO_ADDON_VERSION == "2.1.0"

    # Checksums exist and match
    addons_bytes = (kodi_repo_dir / "addons.xml").read_bytes()
    assert (kodi_repo_dir / "addons.xml.sha256").read_text(encoding="utf-8").strip() == hashlib.sha256(addons_bytes).hexdigest()
    assert (kodi_repo_dir / "addons.xml.md5").read_text(encoding="utf-8").strip() == hashlib.md5(addons_bytes).hexdigest()

    addon_zip_sha = hashlib.sha256(addon_zip.read_bytes()).hexdigest()
    repo_zip = dist_dir / "repository.iptv.flowproxy-2.1.0.zip"
    repo_zip_sha = hashlib.sha256(repo_zip.read_bytes()).hexdigest()
    assert (kodi_repo_dir / "service.iptv.flowproxy" / "service.iptv.flowproxy-2.1.12.zip.sha256").read_text(encoding="utf-8").strip() == addon_zip_sha
    assert (kodi_repo_dir / "repository.iptv.flowproxy" / "repository.iptv.flowproxy-2.1.0.zip.sha256").read_text(encoding="utf-8").strip() == repo_zip_sha

    # Check Kodi 21 metadata and custom --base-url
    meta_root = ET.parse(str(kodi_repo_dir / "repository.iptv.flowproxy" / "addon.xml")).getroot()
    assert meta_root.attrib["version"] == "2.1.0"
    assert meta_root.find("./requires/import[@addon='xbmc.addon']") is not None
    info_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/info")
    checksum_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/checksum")
    hashes_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/hashes")
    assert info_el is not None and info_el.text == "https://example.invalid/custom/repo/addons.xml"
    assert checksum_el is not None and checksum_el.attrib.get("verify") == "sha256"
    assert checksum_el.text == "https://example.invalid/custom/repo/addons.xml.sha256"
    assert hashes_el is not None and hashes_el.text == "sha256"

    # Verify passes cleanly
    assert (
        mod.verify_repo(
            addon_xml_path=addon_xml,
            dist_dir=dist_dir,
            kodi_repo_dir=kodi_repo_dir,
            base_url=custom_base,
        )
        == []
    )


def test_verify_repo_catches_stale_version_and_corrupted_hashes(tmp_path):
    mod = _load_build_repo()
    addon_xml, dist_dir, kodi_repo_dir, _ = _prepare_fixture(tmp_path, version="2.1.12")
    mod.build_repo(
        addon_xml_path=addon_xml,
        dist_dir=dist_dir,
        kodi_repo_dir=kodi_repo_dir,
    )

    # 1. Corrupt addons.xml.sha256
    sha_file = kodi_repo_dir / "addons.xml.sha256"
    orig_sha = sha_file.read_text(encoding="utf-8")
    sha_file.write_text("0" * 64, encoding="utf-8")
    errs = mod.verify_repo(addon_xml_path=addon_xml, dist_dir=dist_dir, kodi_repo_dir=kodi_repo_dir)
    assert any("addons.xml.sha256 mismatch" in e for e in errs)
    sha_file.write_text(orig_sha, encoding="utf-8")

    # 2. Corrupt per-ZIP .sha256 sidecar
    sidecar = kodi_repo_dir / "service.iptv.flowproxy" / "service.iptv.flowproxy-2.1.12.zip.sha256"
    orig_sidecar = sidecar.read_text(encoding="utf-8")
    sidecar.write_text("f" * 64, encoding="utf-8")
    errs = mod.verify_repo(addon_xml_path=addon_xml, dist_dir=dist_dir, kodi_repo_dir=kodi_repo_dir)
    assert any("service.iptv.flowproxy-2.1.12.zip.sha256 mismatch" in e for e in errs)
    sidecar.write_text(orig_sidecar, encoding="utf-8")

    # 3. Bump addon.xml to stale version without rebuilding repo/
    bumped_xml = addon_xml.read_text(encoding="utf-8").replace('version="2.1.12"', 'version="2.1.13"')
    addon_xml.write_text(bumped_xml, encoding="utf-8")
    errs = mod.verify_repo(addon_xml_path=addon_xml, dist_dir=dist_dir, kodi_repo_dir=kodi_repo_dir)
    assert any("service.iptv.flowproxy-2.1.13.zip" in e for e in errs)


def test_verify_repo_clean_checkout_without_dist_zips(tmp_path):
    """verify_repo() must pass on a clean CI checkout where gitignored dist/*.zip is absent."""
    mod = _load_build_repo()
    addon_xml, dist_dir, kodi_repo_dir, _ = _prepare_fixture(tmp_path, version="2.1.12")
    mod.build_repo(
        addon_xml_path=addon_xml,
        dist_dir=dist_dir,
        kodi_repo_dir=kodi_repo_dir,
    )
    empty_dist = tmp_path / "empty_dist"
    empty_dist.mkdir()
    assert (
        mod.verify_repo(
            addon_xml_path=addon_xml,
            dist_dir=empty_dist,
            kodi_repo_dir=kodi_repo_dir,
        )
        == []
    )
    sidecar = kodi_repo_dir / "service.iptv.flowproxy" / "service.iptv.flowproxy-2.1.12.zip.sha256"
    sidecar.write_text("0" * 64, encoding="utf-8")
    errs = mod.verify_repo(addon_xml_path=addon_xml, dist_dir=empty_dist, kodi_repo_dir=kodi_repo_dir)
    assert any("service.iptv.flowproxy-2.1.12.zip.sha256 mismatch" in e for e in errs)
