"""
Módulo de gestión de claves ClearKey de Telecom Flow.
Bóveda local de claves ClearKey (KID:KEY) exclusivamente para canales Flow.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import re
import threading
from typing import Dict, Optional, Tuple

from .utils import fetch_external_asset, get_addon_profile_dir, get_addon_setting, log_info, log_warn
from .fs_utils import atomic_write_bytes

logger = logging.getLogger("flowproxy_keys")

# UUID estándar W3C ClearKey
CLEARKEY_SYSTEM_ID = "e2719d58-a985-b3c9-781a-b030e4d41808"


class FlowKeyVault:
    """Administrador en memoria y disco de claves ClearKey para Telecom Flow."""

    def __init__(self, custom_vault_path: Optional[Path] = None, vault_source: str = ""):
        self._custom_path = custom_vault_path
        self._vault_source = vault_source
        # kid (hex 32) -> key (hex 32)
        self._keys: Dict[str, str] = {}
        # slug / channel_id -> kid
        self._slug_to_kid: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._loaded = False
        self._version = 0
        self._vault_path: Optional[Path] = None
        self.load()

    def _find_vault_file(self) -> Optional[Path]:
        if self._custom_path and self._custom_path.is_file():
            return self._custom_path

        candidates = [get_addon_profile_dir() / "flow_keys_vault.json",
                      Path.home() / ".flow_cache" / "flow_keys_vault.json"]
        for p in candidates:
            if p.is_file():
                return p
        return None

    def load(self, force: bool = False) -> int:
        with self._lock:
            if self._loaded and not force:
                return len(self._keys)

            source = (self._vault_source or get_addon_setting("vault_source", "")).strip()
            vault_path = self._find_vault_file() if not source else None
            if not vault_path and not source:
                log_warn("No se encontró archivo de bóveda ClearKey Flow")
                return 0

            try:
                if source:
                    data = json.loads(fetch_external_asset(source, max_bytes=2 * 1024 * 1024).decode("utf-8"))
                else:
                    with open(vault_path, "r", encoding="utf-8") as f:
                        data = json.load(f)

                raw_keys = data.get("keys", {}) if isinstance(data, dict) else {}
                new_keys: Dict[str, str] = {}
                new_slug_to_kid: Dict[str, str] = {}
                count = 0
                for kid_raw, entry in raw_keys.items():
                    kid = str(kid_raw).replace("-", "").strip().lower()
                    if not re.fullmatch(r"[0-9a-f]{32}", kid):
                        continue
                    if isinstance(entry, dict):
                        key = (entry.get("key") or "").strip().lower()
                        ch_id = (entry.get("channel_id") or "").strip().lower()
                        name = (entry.get("name") or "").strip().lower()
                        if re.fullmatch(r"[0-9a-f]{32}", key):
                            new_keys[kid] = key
                            count += 1
                            if ch_id:
                                new_slug_to_kid[ch_id] = kid
                            if name:
                                new_slug_to_kid[name] = kid
                            aliases = entry.get("aliases")
                            if isinstance(aliases, list):
                                for alias in aliases:
                                    if alias is None:
                                        continue
                                    alias_clean = str(alias).strip().lower()
                                    if alias_clean:
                                        new_slug_to_kid[alias_clean] = kid
                    elif isinstance(entry, str):
                        key = entry.strip().lower()
                        if re.fullmatch(r"[0-9a-f]{32}", key):
                            new_keys[kid] = key
                            count += 1

                # Publicación atómica para lecturas lock-free concurrentes.
                self._keys = new_keys
                self._slug_to_kid = new_slug_to_kid
                self._vault_path = vault_path
                self._loaded = True
                self._version += 1
                log_info(f"Bóveda ClearKey Flow cargada: {count} claves")
                return count
            except Exception as exc:
                log_warn(f"Error cargando bóveda ClearKey Flow: {exc}")
                return 0

    @property
    def key_count(self) -> int:
        return len(self._keys)

    @property
    def slug_count(self) -> int:
        return len(self._slug_to_kid)

    @property
    def vault_path(self) -> Optional[Path]:
        return self._vault_path

    def get_key(self, kid: str) -> Optional[str]:
        """Obtiene la clave (32 hex) a partir del KID (32 hex) sin bloquear lecturas."""
        clean_kid = kid.replace("-", "").strip().lower()
        keys = self._keys
        return keys.get(clean_kid)

    def get_clearkey_hex(self, kid_or_identifier: str) -> Optional[str]:
        """Obtiene la tupla '<kid_hex>:<key_hex>' sin bloquear lecturas."""
        raw_id = kid_or_identifier.strip().lower()
        clean_id = raw_id.replace("-", "")
        keys = self._keys
        slug_to_kid = self._slug_to_kid

        if clean_id in keys:
            return f"{clean_id}:{keys[clean_id]}"

        # Buscar si es un slug o channel_id
        kid = slug_to_kid.get(raw_id) or slug_to_kid.get(clean_id)
        if kid and kid in keys:
            return f"{kid}:{keys[kid]}"
        return None

    def get_kodiprop(self, kid_or_identifier: str) -> Optional[str]:
        """Genera la propiedad Kodi para InputStream Adaptive."""
        ck = self.get_clearkey_hex(kid_or_identifier)
        if ck:
            return f"#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|{ck}"
        return None

    def inject_clearkey_into_mpd(self, mpd_text: str, clearkey_hex: str) -> str:
        """Inyecta descriptor ContentProtection de ClearKey en un MPD si este no lo tiene."""
        if not clearkey_hex or "clearkey" in mpd_text.lower():
            return mpd_text

        parts = clearkey_hex.split(":")
        if len(parts) != 2:
            return mpd_text
        kid_hex, key_hex = parts[0], parts[1]

        descriptor = (
            f'\n      <ContentProtection schemeIdUri="urn:uuid:{CLEARKEY_SYSTEM_ID}" '
            f'value="ClearKey" cenc:default_KID="{kid_hex}"/>\n'
        )

        if "<AdaptationSet" in mpd_text:
            # Inyectar inmediatamente tras la apertura del primer AdaptationSet
            return re.sub(
                r"(<AdaptationSet[^>]*>)",
                r"\1" + descriptor,
                mpd_text,
                count=1,
            )
        elif "<MPD" in mpd_text:
            return mpd_text
        return mpd_text

    def inject_clearkey_into_m3u(self, m3u_entry: str, kid_or_identifier: str) -> str:
        """Inyecta la etiqueta #KODIPROP correspondiente al ClearKey en una entrada M3U."""
        prop = self.get_kodiprop(kid_or_identifier)
        if not prop:
            return m3u_entry
        
        lines = m3u_entry.strip().splitlines()
        new_lines = []
        injected = False
        for line in lines:
            if line.startswith("http://") or line.startswith("https://"):
                if not injected:
                    new_lines.append(prop)
                    injected = True
            new_lines.append(line)
        if not injected:
            new_lines.insert(0, prop)
        return "\n".join(new_lines)


_default_vault: Optional[FlowKeyVault] = None
_vault_lock = threading.Lock()


def import_vault_from_source(source: str, target_dir: Optional[Path] = None) -> Tuple[int, Path]:
    payload = json.loads(fetch_external_asset(source, max_bytes=2 * 1024 * 1024, verify_tls=True).decode("utf-8"))
    raw = payload.get("keys", {}) if isinstance(payload, dict) else {}
    clean = {"keys": {}}
    for kid_raw, entry in raw.items() if isinstance(raw, dict) else []:
        kid = str(kid_raw).replace("-", "").lower()
        key = entry.get("key", "") if isinstance(entry, dict) else entry
        key = str(key).strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}", kid) and re.fullmatch(r"[0-9a-f]{32}", key):
            clean["keys"][kid] = {"key": key}
    destination = Path(target_dir) if target_dir else get_addon_profile_dir()
    path = destination / "flow_keys_vault.json"
    atomic_write_bytes(path, json.dumps(clean, separators=(",", ":")).encode("utf-8"), mode=0o600)
    return len(clean["keys"]), path


def get_default_vault() -> FlowKeyVault:
    global _default_vault
    with _vault_lock:
        if _default_vault is None:
            _default_vault = FlowKeyVault()
        return _default_vault
