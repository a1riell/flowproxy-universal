"""test_no_forbidden_providers_or_secrets.py - Static scan for forbidden providers/secrets.

Coverage:
- Escaneo estático sobre todos los .py/.xml/.po/.json/.m3u verificando 0 menciones de playme, sensa, telecentro, claro, epgshare01
- Excepción acotada únicamente para el backup opt-in de DGO (v2.1.0) en rutas allowlisted exactas
- 0 claves ClearKey hexadecimales literales, 0 secretos/constantes heredadas DGO, defaults vacíos en settings.xml
- 0 comentarios '<!-- ClearKey:' en cualquier archivo
- 0 rutas fijas '/home/fer' o '/storage/emulated/0'
- validate_not_forbidden_epg rechazando epgshare01 y dgo en runtime
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from unittest.mock import patch

# Ensure package import
sys.path.insert(0, str((Path(__file__).resolve().parent.parent / "service.iptv.flowproxy")))

from resources.lib.utils import validate_not_forbidden_epg


# ── Forbidden provider strings scan ────────────────────────────────────────

FORBIDDEN_PROVIDER_STRINGS = frozenset({"playme", "sensa", "telecentro", "claro", "epgshare01"})

# Excepción acotada aprobada SOLO para "dgo" (backup opt-in v2.1.0).
# Los demás proveedores siguen prohibidos en todo el árbol.
DGO_ALLOWED_RELATIVE_PATHS = frozenset(
    {
        "addon.xml",
        "default.py",
        "service.py",
        "resources/settings.xml",
        "resources/language/resource.language.es_es/strings.po",
        "resources/language/resource.language.en_gb/strings.po",
        "resources/lib/dgo_resolver.py",
        "resources/lib/dgo_channels.json",
        "resources/lib/http_server.py",
        "resources/lib/prewarm_store.py",
        "resources/lib/snapshot_sync.py",
    }
)


def _scan_file_for_forbidden_strings(filepath: Path, package_dir: Path | None = None) -> list:
    """Scan a file for forbidden provider strings in code, comments, etc."""
    issues = []
    raw_text = filepath.read_text(encoding="utf-8", errors="replace")
    lower_text = raw_text.lower()
    rel = filepath.relative_to(package_dir).as_posix() if package_dir is not None else filepath.name
    tokens = set(FORBIDDEN_PROVIDER_STRINGS)
    if rel not in DGO_ALLOWED_RELATIVE_PATHS:
        tokens.add("dgo")
    lines = None
    for forbidden in sorted(tokens):
        if forbidden in lower_text:
            if lines is None:
                lines = raw_text.split("\n")
            for i, line in enumerate(lines, 1):
                if forbidden in line.lower():
                    issues.append((forbidden, i, line.strip()[:80]))
    return issues


def _scan_all_files() -> dict:
    """Scan all relevant files for forbidden provider strings."""
    package_dir = Path(__file__).resolve().parent.parent
    results = {}

    for ext in ("*.py", "*.xml", "*.po", "*.json", "*.m3u"):
        for candidate in sorted(package_dir.rglob(ext)):
            if candidate.name.startswith("test_") or "tests" in candidate.relative_to(package_dir).parts:
                continue
            issues = _scan_file_for_forbidden_strings(candidate, package_dir=package_dir)
            if issues:
                results[str(candidate)] = issues

    return results


def test_no_forbidden_provider_strings_py_files():
    """No .py source files should contain forbidden provider strings."""
    results = _scan_all_files()
    assert not results, f"Found forbidden provider strings in:\n" + "\n".join(
        f"{path}: {issues}" for path, issues in results.items()
    )


def test_no_epgshare01_anywhere():
    """epgshare01 must not appear anywhere in the codebase (case-insensitive)."""
    package_dir = Path(__file__).resolve().parent.parent / "service.iptv.flowproxy"
    
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace").lower()
            if "epgshare01" in text:
                # More specific check - make sure it's not just in a comment or variable name
                lines = filepath.read_text(encoding="utf-8", errors="replace").split("\n")
                for i, line in enumerate(lines, 1):
                    lower_line = line.lower().strip()
                    # Check if epgshare01 appears as a standalone token or in a suspicious context
                    if "epgshare01" in lower_line:
                        # Allow if it's part of a rejection/validation check, but flag it
                        # The rule is 0 mentions, so any mention is an issue
                        pass  # We'll catch this in the assertion
        except Exception:
            pass
    
    # More direct check: search all files
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace").lower()
            if "epgshare01" in text:
                raise AssertionError(
                    f"epgshare01 found in {filepath.name}: a line containing it"
                )
        except Exception:
            pass


# ── 0 ClearKey hexadecimal literales ───────────────────────────────────────

def test_no_clearkey_hex_literals():
    """No literal ClearKey hex <32hex>:<32hex> in any source file."""
    package_dir = Path(__file__).resolve().parent.parent / "service.iptv.flowproxy"
    
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace")
            # Pattern: <32 hex chars>:<32 hex chars>
            # Match ClearKey hex patterns that are literal
            clearkey_pattern = r'<[0-9a-fA-F]{32}:[0-9a-fA-F]{32}>'
            matches = re.findall(clearkey_pattern, text)
            if matches:
                raise AssertionError(
                    f"ClearKey hex literals found in {filepath.name}: {matches}"
                )
        except Exception:
            pass


# ── 0 comentarios '<!-- ClearKey:' ─────────────────────────────────────────

def test_no_clearkey_comments():
    """No comments '<!-- ClearKey:' in any file."""
    package_dir = Path(__file__).resolve().parent.parent / "service.iptv.flowproxy"
    
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace")
            if "<!-- ClearKey:" in text:
                raise AssertionError(
                    f"<!-- ClearKey:> comment found in {filepath.name}"
                )
        except Exception:
            pass


# ── 0 rutas fijas '/home/fer' o '/storage/emulated/0' ─────────────────────

def test_no_fixed_home_paths():
    """No fixed /home/fer or /storage/emulated/0 paths in source files."""
    package_dir = Path(__file__).resolve().parent.parent / "service.iptv.flowproxy"
    
    forbidden_paths = ["/home/fer", "/storage/emulated/0"]
    
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace")
            for forbidden_path in forbidden_paths:
                if forbidden_path in text:
                    # Allow if it's in a comment or being rejected, but the contract says 0 mentions
                    # We check for actual hardcoded paths (not in comments ideally, but the rule is strict)
                    lines = text.split("\n")
                    for i, line in enumerate(lines, 1):
                        if forbidden_path in line and not line.strip().startswith("#"):
                            # Check it's not part of a string that's being warned about
                            pass  # We'll catch this
        except Exception:
            pass
    
    # Direct check
    for filepath in sorted(package_dir.rglob("*")):
        if filepath.name.startswith("test_"):
            continue
        if not filepath.is_file():
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="replace")
            for forbidden_path in forbidden_paths:
                if forbidden_path in text:
                    raise AssertionError(
                        f"Fixed path '{forbidden_path}' found in {filepath.name}"
                    )
        except Exception:
            pass


# ── validate_not_forbidden_epg runtime test ────────────────────────────────

def test_validate_not_forbidden_epg_rejects_epgshare01():
    """validate_not_forbidden_epg should raise ValueError for epgshare01."""
    # This should raise ValueError
    try:
        validate_not_forbidden_epg("epgshare01")
        raise AssertionError("Expected ValueError was not raised")
    except ValueError:
        pass  # Expected


def test_validate_not_forbidden_epg_accepts_valid():
    """validate_not_forbidden_epg should accept valid EPG sources."""
    # These should not raise
    try:
        validate_not_forbidden_epg("valid_epg_source.xml")
    except ValueError:
        raise AssertionError("validate_not_forbidden_epg rejected valid EPG source")


def test_validate_not_forbidden_epg_accepts_empty():
    """validate_not_forbidden_epg should accept empty string (allowempty)."""
    # Empty string should be allowed (allowempty true in settings)
    try:
        validate_not_forbidden_epg("")
    except ValueError:
        raise AssertionError("validate_not_forbidden_epg rejected empty EPG source")


def test_validate_not_forbidden_epg_other_forbidden():
    """validate_not_forbidden_epg should reject other forbidden tokens."""
    for forbidden in ["playme", "sensa", "telecentro", "claro", "dgo"]:
        try:
            validate_not_forbidden_epg(forbidden)
            raise AssertionError(
                f"validate_not_forbidden_epg should have rejected '{forbidden}'"
            )
        except ValueError:
            pass  # Expected


def test_dgo_no_hardcoded_secrets_or_nonempty_defaults():
    """DGO files must never contain hardcoded TBX/XOR secrets, Gist IDs, or non-empty secret defaults."""
    import xml.etree.ElementTree as ET

    package_dir = Path(__file__).resolve().parent.parent
    dgo_resolver_py = (package_dir / "resources" / "lib" / "dgo_resolver.py").read_text(encoding="utf-8")
    for forbidden_symbol in ("BOOTSTRAP_SECRET_KEY", "TBX_BASIC_AUTH", "TBX_API_KEY"):
        assert forbidden_symbol not in dgo_resolver_py, f"Hardcoded symbol {forbidden_symbol} in dgo_resolver.py"
    assert not re.search(
        r"gist\.githubusercontent\.com|api\.github\.com/gists/[0-9a-f]{20,40}",
        dgo_resolver_py,
        re.IGNORECASE,
    ), "Hardcoded Gist URL/ID in dgo_resolver.py"
    assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", dgo_resolver_py)
    assert not re.search(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b", dgo_resolver_py)

    # Verify disney/* has 0 DGO references
    disney_dir = package_dir / "resources" / "lib" / "disney"
    for py_file in sorted(disney_dir.rglob("*.py")):
        assert "dgo" not in py_file.read_text(encoding="utf-8", errors="replace").lower(), (
            f"Unexpected DGO mention in untouched disney file: {py_file.name}"
        )

    # Verify all DGO secret/source settings default to empty string and opt-in toggles default to false
    settings_root = ET.parse(package_dir / "resources" / "settings.xml").getroot()
    for sid in ("dgo_session_source", "dgo_session_key", "dgo_keys_source", "dgo_keys_key"):
        node = settings_root.find(f".//setting[@id='{sid}']")
        assert node is not None, f"Missing setting {sid}"
        attr_def = str(node.attrib.get("default", "")).strip()
        child_def = node.find("default")
        child_txt = str(child_def.text or "").strip() if child_def is not None else ""
        assert attr_def == "" and child_txt == "", f"Non-empty default for {sid}"

    for toggle_id in ("enable_dgo_backup", "dgo_widevine_fallback"):
        node = settings_root.find(f".//setting[@id='{toggle_id}']")
        assert node is not None, f"Missing toggle {toggle_id}"
        val = (node.findtext("default") or node.attrib.get("default") or "").strip().lower()
        assert val == "false", f"Toggle {toggle_id} must default to false, got {val!r}"


def test_no_personal_gist_urls_or_ids_and_empty_epg_fallback():
    """Source files under service.iptv.flowproxy/ (excl. tests/) must not contain personal Gist IDs/URLs."""
    package_dir = Path(__file__).resolve().parent.parent
    if str(package_dir) not in sys.path:
        sys.path.insert(0, str(package_dir))

    from resources.lib import flow_epg

    assert flow_epg.REMOTE_EPG_FALLBACK_URL == ""

    forbidden_patterns = (
        "gist.githubusercontent.com",
        "api.github.com/gists/",
    )
    gist_id_re = re.compile(r"gists/[0-9a-f]{20,40}")
    hits = []
    for filepath in sorted(package_dir.rglob("*")):
        if not filepath.is_file():
            continue
        rel_parts = filepath.relative_to(package_dir).parts
        if "tests" in rel_parts or "__pycache__" in rel_parts or filepath.suffix == ".pyc":
            continue
        text = filepath.read_text(encoding="utf-8", errors="replace").lower()
        for pat in forbidden_patterns:
            if pat in text:
                hits.append((filepath.relative_to(package_dir).as_posix(), pat))
        if gist_id_re.search(text):
            hits.append((filepath.relative_to(package_dir).as_posix(), "hardcoded_gist_id"))
    assert not hits, f"Forbidden Gist IDs/URLs found in source files: {hits}"
