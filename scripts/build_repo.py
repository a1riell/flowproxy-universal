#!/usr/bin/env python3
"""Build and verify static Kodi Repository & HTTPS File Manager index under repo/."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_XML_PATH = REPO_ROOT / "service.iptv.flowproxy" / "addon.xml"
DIST_DIR = REPO_ROOT / "dist"
KODI_REPO_DIR = REPO_ROOT / "repo"

REPO_ADDON_ID = "repository.iptv.flowproxy"
REPO_ADDON_VERSION = "2.1.0"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/a1riell/flowproxy-universal/main/repo"


def _normalize_base_url(base_url: str) -> str:
    return base_url.strip().rstrip("/")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def _read_addon_meta(addon_xml_path: Path) -> tuple[str, str]:
    addon_root = ET.parse(str(addon_xml_path)).getroot()
    addon_id = str(addon_root.attrib.get("id", "")).strip()
    addon_ver = str(addon_root.attrib.get("version", "")).strip()
    if not addon_id or not addon_ver:
        raise ValueError(f"{addon_xml_path} must contain non-empty id and version attributes")
    return addon_id, addon_ver


def render_repo_addon_xml(base_url: str = DEFAULT_BASE_URL) -> str:
    clean_base = _normalize_base_url(base_url)
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<addon id="{REPO_ADDON_ID}" name="Flow IPTV Universal Repository" version="{REPO_ADDON_VERSION}" provider-name="TVStack Universal">
    <requires>
        <import addon="xbmc.addon" version="12.0.0"/>
    </requires>
    <extension point="xbmc.addon.repository" name="Flow IPTV Universal Repository">
        <dir>
            <info compressed="false">{clean_base}/addons.xml</info>
            <checksum verify="sha256">{clean_base}/addons.xml.sha256</checksum>
            <datadir zip="true">{clean_base}/</datadir>
            <hashes>sha256</hashes>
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


def build_repo(
    *,
    addon_xml_path: Path = ADDON_XML_PATH,
    dist_dir: Path = DIST_DIR,
    kodi_repo_dir: Path = KODI_REPO_DIR,
    base_url: str = DEFAULT_BASE_URL,
) -> dict[str, str]:
    clean_base = _normalize_base_url(base_url)
    addon_id, addon_ver = _read_addon_meta(addon_xml_path)
    addon_zip_src = dist_dir / f"{addon_id}-{addon_ver}.zip"
    if not addon_zip_src.is_file():
        raise FileNotFoundError(f"Run scripts/build_zip.py first: missing {addon_zip_src}")

    repo_addon_xml = render_repo_addon_xml(clean_base)

    if kodi_repo_dir.exists():
        shutil.rmtree(kodi_repo_dir)
    (kodi_repo_dir / addon_id).mkdir(parents=True, exist_ok=True)
    (kodi_repo_dir / REPO_ADDON_ID).mkdir(parents=True, exist_ok=True)

    # Copy verified service.iptv.flowproxy-<ver>.zip into repo/<addon_id>/
    addon_zip_dst = kodi_repo_dir / addon_id / addon_zip_src.name
    shutil.copy2(addon_zip_src, addon_zip_dst)
    addon_zip_sha = _sha256_file(addon_zip_dst)
    (kodi_repo_dir / addon_id / f"{addon_zip_src.name}.sha256").write_text(
        addon_zip_sha, encoding="utf-8"
    )
    (kodi_repo_dir / addon_id / "addon.xml").write_text(
        addon_xml_path.read_text(encoding="utf-8"), encoding="utf-8"
    )

    # Build repository.iptv.flowproxy-<REPO_ADDON_VERSION>.zip
    repo_zip_name = f"{REPO_ADDON_ID}-{REPO_ADDON_VERSION}.zip"
    repo_zip_dist = dist_dir / repo_zip_name
    dist_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(repo_zip_dist, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{REPO_ADDON_ID}/addon.xml", repo_addon_xml)
    repo_zip_dst = kodi_repo_dir / REPO_ADDON_ID / repo_zip_name
    shutil.copy2(repo_zip_dist, repo_zip_dst)
    repo_zip_sha = _sha256_file(repo_zip_dst)
    (kodi_repo_dir / REPO_ADDON_ID / f"{repo_zip_name}.sha256").write_text(
        repo_zip_sha, encoding="utf-8"
    )
    (kodi_repo_dir / REPO_ADDON_ID / "addon.xml").write_text(
        repo_addon_xml, encoding="utf-8"
    )

    # Generate addons.xml + addons.xml.sha256 + addons.xml.md5 (backward compat)
    addon_xml_body = addon_xml_path.read_text(encoding="utf-8")
    addon_xml_body = "\n".join(
        ln for ln in addon_xml_body.splitlines() if not ln.strip().startswith("<?xml")
    )
    repo_xml_body = "\n".join(
        ln for ln in repo_addon_xml.splitlines() if not ln.strip().startswith("<?xml")
    )
    addons_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f"<addons>\n{repo_xml_body}\n{addon_xml_body}\n</addons>\n"
    )
    addons_xml_bytes = addons_xml.encode("utf-8")
    (kodi_repo_dir / "addons.xml").write_bytes(addons_xml_bytes)
    sha256_hex = _sha256_bytes(addons_xml_bytes)
    md5_hex = _md5_bytes(addons_xml_bytes)
    (kodi_repo_dir / "addons.xml.sha256").write_text(sha256_hex, encoding="utf-8")
    (kodi_repo_dir / "addons.xml.md5").write_text(md5_hex, encoding="utf-8")

    # Generate simple HTML directory index for Kodi File Manager HTTPS browsing (GitHub Pages)
    index_html = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Flow IPTV Universal Kodi Repo</title></head><body>\n"
        f"<a href='{REPO_ADDON_ID}/{repo_zip_name}'>{repo_zip_name}</a><br>\n"
        f"<a href='{addon_id}/{addon_zip_src.name}'>{addon_zip_src.name}</a>\n"
        "</body></html>\n"
    )
    (kodi_repo_dir / "index.html").write_text(index_html, encoding="utf-8")

    return {
        "addon_id": addon_id,
        "addon_version": addon_ver,
        "addon_zip": str(addon_zip_src),
        "addon_zip_sha256": addon_zip_sha,
        "repo_zip": str(repo_zip_dist),
        "repo_zip_sha256": repo_zip_sha,
        "addons_xml_sha256": sha256_hex,
        "addons_xml_md5": md5_hex,
        "base_url": clean_base,
    }


def verify_repo(
    *,
    addon_xml_path: Path = ADDON_XML_PATH,
    dist_dir: Path = DIST_DIR,
    kodi_repo_dir: Path = KODI_REPO_DIR,
    base_url: str | None = None,
) -> list[str]:
    """Fail-closed verification of repo/ integrity against addon.xml and dist/."""
    errors: list[str] = []
    try:
        addon_id, addon_ver = _read_addon_meta(addon_xml_path)
    except Exception as exc:
        return [f"Cannot read addon metadata from {addon_xml_path}: {exc}"]

    addon_zip_name = f"{addon_id}-{addon_ver}.zip"
    repo_zip_name = f"{REPO_ADDON_ID}-{REPO_ADDON_VERSION}.zip"

    dist_addon_zip = dist_dir / addon_zip_name
    dist_repo_zip = dist_dir / repo_zip_name
    repo_addons_xml = kodi_repo_dir / "addons.xml"
    repo_addons_sha = kodi_repo_dir / "addons.xml.sha256"
    repo_addons_md5 = kodi_repo_dir / "addons.xml.md5"
    repo_index_html = kodi_repo_dir / "index.html"
    repo_addon_dir = kodi_repo_dir / addon_id
    repo_meta_dir = kodi_repo_dir / REPO_ADDON_ID
    repo_addon_zip = repo_addon_dir / addon_zip_name
    repo_addon_zip_sha = repo_addon_dir / f"{addon_zip_name}.sha256"
    repo_addon_xml_copy = repo_addon_dir / "addon.xml"
    repo_meta_zip = repo_meta_dir / repo_zip_name
    repo_meta_zip_sha = repo_meta_dir / f"{repo_zip_name}.sha256"
    repo_meta_xml = repo_meta_dir / "addon.xml"

    required_paths = (
        repo_addons_xml,
        repo_addons_sha,
        repo_addons_md5,
        repo_index_html,
        repo_addon_zip,
        repo_addon_zip_sha,
        repo_addon_xml_copy,
        repo_meta_zip,
        repo_meta_zip_sha,
        repo_meta_xml,
    )
    for path in required_paths:
        if not path.is_file():
            errors.append(f"Missing required file: {path}")

    if errors:
        return errors

    # Verify addons.xml checksums & embedded versions
    addons_bytes = repo_addons_xml.read_bytes()
    actual_sha256 = _sha256_bytes(addons_bytes)
    expected_sha256 = repo_addons_sha.read_text(encoding="utf-8").strip().lower()
    if actual_sha256 != expected_sha256:
        errors.append(
            f"addons.xml.sha256 mismatch: expected {expected_sha256}, actual {actual_sha256}"
        )

    actual_md5 = _md5_bytes(addons_bytes)
    expected_md5 = repo_addons_md5.read_text(encoding="utf-8").strip().lower()
    if actual_md5 != expected_md5:
        errors.append(
            f"addons.xml.md5 mismatch: expected {expected_md5}, actual {actual_md5}"
        )

    try:
        addons_root = ET.fromstring(addons_bytes.decode("utf-8"))
        found_versions: dict[str, str] = {}
        for node in addons_root.findall("addon"):
            aid = str(node.attrib.get("id", "")).strip()
            aver = str(node.attrib.get("version", "")).strip()
            if aid:
                found_versions[aid] = aver
        if found_versions.get(addon_id) != addon_ver:
            errors.append(
                f"addons.xml {addon_id} version mismatch: expected {addon_ver}, found {found_versions.get(addon_id)!r}"
            )
        if found_versions.get(REPO_ADDON_ID) != REPO_ADDON_VERSION:
            errors.append(
                f"addons.xml {REPO_ADDON_ID} version mismatch: expected {REPO_ADDON_VERSION}, found {found_versions.get(REPO_ADDON_ID)!r}"
            )
    except Exception as exc:
        errors.append(f"Invalid addons.xml: {exc}")

    # Verify copied addon.xml versions and Kodi 21 repo manifest metadata
    try:
        copied_id, copied_ver = _read_addon_meta(repo_addon_xml_copy)
        if (copied_id, copied_ver) != (addon_id, addon_ver):
            errors.append(
                f"repo/{addon_id}/addon.xml mismatch: expected {addon_id} {addon_ver}, found {copied_id} {copied_ver}"
            )
    except Exception as exc:
        errors.append(f"Invalid repo/{addon_id}/addon.xml: {exc}")

    try:
        meta_root = ET.parse(str(repo_meta_xml)).getroot()
        meta_id = str(meta_root.attrib.get("id", "")).strip()
        meta_ver = str(meta_root.attrib.get("version", "")).strip()
        if (meta_id, meta_ver) != (REPO_ADDON_ID, REPO_ADDON_VERSION):
            errors.append(
                f"repo/{REPO_ADDON_ID}/addon.xml mismatch: expected {REPO_ADDON_ID} {REPO_ADDON_VERSION}, found {meta_id} {meta_ver}"
            )
        xbmc_import = meta_root.find("./requires/import[@addon='xbmc.addon']")
        if xbmc_import is None:
            errors.append(f"repo/{REPO_ADDON_ID}/addon.xml missing xbmc.addon requirement")
        checksum_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/checksum")
        if checksum_el is None or checksum_el.attrib.get("verify") != "sha256":
            errors.append(f"repo/{REPO_ADDON_ID}/addon.xml missing checksum verify='sha256'")
        hashes_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/hashes")
        if hashes_el is None or (hashes_el.text or "").strip().lower() != "sha256":
            errors.append(f"repo/{REPO_ADDON_ID}/addon.xml missing <hashes>sha256</hashes>")
        if base_url is not None:
            clean_base = _normalize_base_url(base_url)
            info_el = meta_root.find("./extension[@point='xbmc.addon.repository']/dir/info")
            if info_el is None or (info_el.text or "").strip() != f"{clean_base}/addons.xml":
                errors.append(
                    f"repo/{REPO_ADDON_ID}/addon.xml info URL mismatch: expected {clean_base}/addons.xml"
                )
    except Exception as exc:
        errors.append(f"Invalid repo/{REPO_ADDON_ID}/addon.xml: {exc}")

    # Verify ZIP integrity, internal addon.xml metadata, sidecars, and dist/ (if present)
    for label, expected_id, expected_ver, dist_zip, repo_zip, sidecar in (
        (addon_zip_name, addon_id, addon_ver, dist_addon_zip, repo_addon_zip, repo_addon_zip_sha),
        (repo_zip_name, REPO_ADDON_ID, REPO_ADDON_VERSION, dist_repo_zip, repo_meta_zip, repo_meta_zip_sha),
    ):
        repo_sha = _sha256_file(repo_zip)
        sidecar_sha = sidecar.read_text(encoding="utf-8").strip().lower()
        if repo_sha != sidecar_sha:
            errors.append(
                f"{label}.sha256 mismatch: sidecar {sidecar_sha}, actual {repo_sha}"
            )
        try:
            with zipfile.ZipFile(repo_zip, "r") as zf:
                bad_member = zf.testzip()
                if bad_member is not None:
                    errors.append(f"{label} corrupted ZIP member: {bad_member}")
                inner_xml_name = f"{expected_id}/addon.xml"
                if inner_xml_name not in zf.namelist():
                    errors.append(f"{label} missing {inner_xml_name}")
                else:
                    inner_root = ET.fromstring(zf.read(inner_xml_name).decode("utf-8"))
                    inner_id = str(inner_root.attrib.get("id", "")).strip()
                    inner_ver = str(inner_root.attrib.get("version", "")).strip()
                    if (inner_id, inner_ver) != (expected_id, expected_ver):
                        errors.append(
                            f"{label} internal addon.xml mismatch: expected {expected_id} {expected_ver}, found {inner_id} {inner_ver}"
                        )
        except Exception as exc:
            errors.append(f"Invalid ZIP {label}: {exc}")
        if dist_zip.is_file():
            dist_sha = _sha256_file(dist_zip)
            if dist_sha != repo_sha:
                errors.append(
                    f"{label} hash mismatch between dist/ ({dist_sha}) and repo/ ({repo_sha})"
                )

    # Verify index.html references both ZIPs
    index_text = repo_index_html.read_text(encoding="utf-8")
    for expected_ref in (f"{REPO_ADDON_ID}/{repo_zip_name}", f"{addon_id}/{addon_zip_name}"):
        if expected_ref not in index_text:
            errors.append(f"index.html missing link to {expected_ref}")

    return errors


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build or verify Flow IPTV Universal Kodi repo.")
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Base URL for Kodi repository metadata (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing repo/ matches service.iptv.flowproxy/addon.xml and dist/ (fail-closed).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.verify:
        errors = verify_repo(base_url=args.base_url if "--base-url" in (argv or sys.argv[1:]) else None)
        if errors:
            print("REPO VERIFY: ERROR", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        addon_id, addon_ver = _read_addon_meta(ADDON_XML_PATH)
        print(
            f"REPO VERIFY: OK ({addon_id}={addon_ver}, {REPO_ADDON_ID}={REPO_ADDON_VERSION}, "
            f"addons.xml.sha256={(KODI_REPO_DIR / 'addons.xml.sha256').read_text(encoding='utf-8').strip()})"
        )
        return 0

    info = build_repo(base_url=args.base_url)
    print(
        f"Kodi repo generated: {info['repo_zip']} "
        f"(addon={info['addon_id']}-{info['addon_version']}, "
        f"addons.xml.sha256={info['addons_xml_sha256']}, "
        f"addons.xml.md5={info['addons_xml_md5']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
