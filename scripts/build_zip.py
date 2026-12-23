#!/usr/bin/env python3
"""Build and validate the distributable ZIP package for service.iptv.flowproxy.

- Reads addon id and version from addon.xml to generate ZIP name.
- Excludes certain directories/files and secret patterns.
- Validates ZIP contents against contract rules.
- Prints size, file count, and SHA-256 hash.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
import zipfile

# Project layout
REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_DIR = REPO_ROOT / "service.iptv.flowproxy"
DIST_DIR = REPO_ROOT / "dist"

# ---------------------------------------------------------------------------
# Dynamic values from addon.xml
# ---------------------------------------------------------------------------
ADDON_XML = ADDON_DIR / "addon.xml"
if not ADDON_XML.is_file():
    raise FileNotFoundError(f"Missing {ADDON_XML}")
tree = ET.parse(str(ADDON_XML))
root = tree.getroot()
ADDON_ID = root.attrib.get("id")
ADDON_VERSION = root.attrib.get("version")
if not ADDON_ID or not ADDON_VERSION:
    raise ValueError("addon.xml must contain id and version attributes")
ZIP_NAME = f"{ADDON_ID}-{ADDON_VERSION}.zip"
ZIP_PATH = DIST_DIR / ZIP_NAME

# ---------------------------------------------------------------------------
# Exclusion rules
# ---------------------------------------------------------------------------
EXCLUDED_DIRS = {
    "__pycache__",
    ".pytest_cache",
    "tests",
}
EXCLUDED_FILE_PATTERNS = (
    "*.pyc",
    "*.pyo",
    "*.bak",
    "*.safe",
    "*.tmp*",
    ".DS_Store",
    "Thumbs.db",
    "active_port.json",
    "initial_settings.json",
    "flow_keys_vault.json",
    "disney_session.json",
    "disney_bindings.json",
    "disney_session.lock",
    "flow_credentials.json",
    "dgo_session.json",
    "dgo_device_credentials.json",
    "dgo_keys_vault.json",
    "dgo_circuit.json",
    "dgo_credentials.json",
)
# Any static .m3u inside resources/data/ must be excluded as well.
STATIC_M3U_PATTERN = "resources/data/*.m3u"

# ---------------------------------------------------------------------------
# Secret/forbidden patterns
# ---------------------------------------------------------------------------
CLEARKEY_RE = re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
COMMENT_CLEARKEY_RE = re.compile(r"<!--\s*ClearKey:")
FIXED_PATH_RE = re.compile(r"/home/fer|/storage/emulated/0")

FORBIDDEN_PROVIDERS_RE = re.compile(
    r"\b(playme|sensa|telecentro|claro|epgshare01)\b",
    re.IGNORECASE,
)

# Excepción acotada aprobada únicamente para el módulo backup DGO (v2.1.0).
# Cualquier aparición de "dgo" fuera de esta allowlist exacta falla el build.
DGO_RE = re.compile(r"\bdgo\b", re.IGNORECASE)
DGO_ALLOWED_ARCHIVE_FILES = frozenset(
    {
        "service.iptv.flowproxy/addon.xml",
        "service.iptv.flowproxy/default.py",
        "service.iptv.flowproxy/service.py",
        "service.iptv.flowproxy/resources/settings.xml",
        "service.iptv.flowproxy/resources/language/resource.language.es_es/strings.po",
        "service.iptv.flowproxy/resources/language/resource.language.en_gb/strings.po",
        "service.iptv.flowproxy/resources/lib/dgo_resolver.py",
        "service.iptv.flowproxy/resources/lib/dgo_channels.json",
        "service.iptv.flowproxy/resources/lib/http_server.py",
        "service.iptv.flowproxy/resources/lib/prewarm_store.py",
        "service.iptv.flowproxy/resources/lib/snapshot_sync.py",
    }
)

FORBIDDEN_SECRET_SYMBOLS_RE = re.compile(
    r"\b(BOOTSTRAP_SECRET_KEY|TBX_BASIC_AUTH|TBX_API_KEY)\b"
)

FORBIDDEN_COUPLINGS = {
    "HomeMenuNoVideosButton",
    "skin.estuary",
    "instance-settings-1.xml",
}

# Allowed optional compatibility strings (do NOT treat as errors)
ALLOWED_OPTIONAL = {"wait_for_selector", "tvstack.selected_mode"}

# Settings IDs that must have empty defaults
SECRET_SETTING_IDS = (
    "vault_source",
    "vault_key",
    "flow_credentials_source",
    "flow_credentials_key",
    "epg_source",
    "disney_session_source",
    "disney_session_key",
    "dgo_session_source",
    "dgo_session_key",
    "dgo_keys_source",
    "dgo_keys_key",
)

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
def _should_exclude(rel_parts: tuple[str, ...], filename: str) -> bool:
    # Directory exclusions
    for part in rel_parts:
        if part in EXCLUDED_DIRS:
            return True
    # File pattern exclusions
    for pattern in EXCLUDED_FILE_PATTERNS:
        if fnmatch.fnmatch(filename, pattern):
            return True
    # Static .m3u under resources/data/
    if fnmatch.fnmatch(Path(*rel_parts).as_posix(), STATIC_M3U_PATTERN):
        return True
    return False


def collect_files() -> list[tuple[Path, str]]:
    if not ADDON_DIR.is_dir():
        raise FileNotFoundError(f"Addon directory not found: {ADDON_DIR}")
    items: list[tuple[Path, str]] = []
    for path in sorted(ADDON_DIR.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ADDON_DIR)
        if _should_exclude(rel.parts, path.name):
            continue
        # Archive name must start with addon id
        arcname = (Path(ADDON_ID) / rel).as_posix()
        items.append((path, arcname))
    return items


def build_zip(items: list[tuple[Path, str]]) -> Path:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src, arcname in items:
            zf.write(src, arcname)
    return ZIP_PATH


def _check_settings_xml(zf: zipfile.ZipFile, name: str, errors: list[str]) -> None:
    raw_xml = zf.read(name).decode("utf-8", errors="replace")
    try:
        root_xml = ET.fromstring(raw_xml)
        for sid in SECRET_SETTING_IDS:
            for node in root_xml.findall(f".//setting[@id='{sid}']"):
                # Check attribute default
                attr_default = str(node.attrib.get("default", "")).strip()
                # Check child <default> element
                child = node.find("default")
                child_text = str(child.text or "").strip() if child is not None else ""
                if attr_default or child_text:
                    errors.append(
                        f"Non-empty default for secret setting '{sid}' in settings.xml"
                    )
    except ET.ParseError as exc:
        errors.append(f"settings.xml XML parse error: {exc}")


def _scan_text_content(content: str, name: str, errors: list[str]) -> None:
    lower = content.lower()
    # Secret patterns
    if CLEARKEY_RE.search(content):
        errors.append(f"ClearKey hex pattern detected in {name}")
    if JWT_RE.search(content):
        errors.append(f"JWT token pattern detected in {name}")
    if COMMENT_CLEARKEY_RE.search(content):
        errors.append(f"Comment with ClearKey found in {name}")
    if FIXED_PATH_RE.search(content):
        errors.append(f"Hard-coded device path found in {name}")
    # Forbidden providers (word-boundary regex)
    m_prov = FORBIDDEN_PROVIDERS_RE.search(content)
    if m_prov:
        errors.append(f"Forbidden provider '{m_prov.group(0)}' found in {name}")
    # Scoped DGO allowlist: only allowed in explicit v2.1.0 DGO files
    if name not in DGO_ALLOWED_ARCHIVE_FILES and DGO_RE.search(content):
        errors.append(f"Unexpected DGO reference outside allowlist in {name}")
    # Forbidden secret symbol names (hardcoded legacy keys)
    m_sym = FORBIDDEN_SECRET_SYMBOLS_RE.search(content)
    if m_sym:
        errors.append(f"Forbidden legacy secret symbol '{m_sym.group(0)}' found in {name}")
    # Forbidden couplings (skip allowed optional strings)
    for coupling in FORBIDDEN_COUPLINGS:
        if coupling.lower() in lower:
            errors.append(f"Forbidden coupling '{coupling}' found in {name}")


def validate_zip(zip_path: Path) -> list[str]:
    errors: list[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        # a) Corruption check and root path validation
        bad = zf.testzip()
        if bad is not None:
            errors.append(f"Corrupted member in ZIP: {bad}")
        for name in zf.namelist():
            if not name.startswith(f"{ADDON_ID}/"):
                errors.append(f"Entry outside root '{ADDON_ID}/': {name}")
            parts = Path(name).parts
            # b) Excluded directories/files should not appear
            if any(part in EXCLUDED_DIRS for part in parts):
                errors.append(f"Excluded directory present in ZIP: {name}")
            if any(fnmatch.fnmatch(Path(name).name, pat) for pat in EXCLUDED_FILE_PATTERNS):
                errors.append(f"Excluded file pattern present in ZIP: {name}")
            # c) Check settings.xml defaults (path may vary)
            if Path(name).name == "settings.xml":
                _check_settings_xml(zf, name, errors)
            # d/e/f) Scan textual content for secrets and forbidden strings
            ext = Path(name).suffix.lower()
            if ext in {".py", ".xml", ".json", ".txt", ".po", ".m3u"}:
                try:
                    txt = zf.read(name).decode("utf-8", errors="replace")
                    _scan_text_content(txt, name, errors)
                except Exception:
                    # Binary or unreadable - ignore for text checks
                    pass
    return errors


def main() -> int:
    items = collect_files()
    zip_path = build_zip(items)
    errors = validate_zip(zip_path)
    # Reporting
    total_uncompressed = sum(src.stat().st_size for src, _ in items)
    zip_size = zip_path.stat().st_size
    sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    print(f"ZIP generated: {zip_path}")
    print(f"Files packaged: {len(items)}")
    print(f"Uncompressed size: {total_uncompressed:,} bytes")
    print(f"ZIP size: {zip_size:,} bytes")
    print(f"SHA-256: {sha256}")
    if errors:
        print("STATUS: ERROR", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("STATUS: OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())
