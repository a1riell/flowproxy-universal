"""
Módulo de gestión de claves ClearKey de Telecom Flow.
Bóveda local de claves ClearKey (KID:KEY) exclusivamente para canales Flow.
"""

from __future__ import annotations

import gc
import json
import logging
from pathlib import Path
import re
import threading
from typing import Any, Dict, List, Optional, Tuple

from .utils import fetch_external_asset, get_addon_profile_dir, get_addon_setting, log_info, log_warn
from .fs_utils import atomic_write_bytes

logger = logging.getLogger("flowproxy_keys")

# UUID estándar W3C ClearKey
CLEARKEY_SYSTEM_ID = "e2719d58-a985-b3c9-781a-b030e4d41808"
VAULT_MAX_BYTES = 8 * 1024 * 1024

_CDN_CHID_RE = re.compile(r'live/c\d+eds/([^/]+)/', re.IGNORECASE)


def extract_cdn_channel_id(seed_rel: str) -> str:
    match = _CDN_CHID_RE.search(seed_rel or "")
    return match.group(1).strip() if match else ""


def _identifier_variants(raw: str) -> List[str]:
    if not raw:
        return []
    base = str(raw).strip().lower()
    if not base:
        return []
    variants: List[str] = []
    for value in (
        base,
        re.sub(r'[^a-z0-9]+', '-', base).strip('-'),
        re.sub(r'[^a-z0-9]+', '', base),
    ):
        if value and value not in variants:
            variants.append(value)
    return variants


def _entry_rank(entry: dict) -> Tuple[int, str, str]:
    source = str(entry.get('source') or '').strip().lower()
    non_hist = 0 if source == 'historical_backup' else 1
    last_v = str(entry.get('last_verified') or entry.get('updated_at') or '').strip()
    first_s = str(entry.get('first_seen') or '').strip()
    return (non_hist, last_v, first_s)


class FlowKeyVault:
    """Administrador en memoria y disco de claves ClearKey para Telecom Flow."""

    def __init__(
        self,
        custom_vault_path: Optional[Path] = None,
        vault_source: str = "",
        vault_key: str = "",
    ):
        self._custom_path = custom_vault_path
        self._vault_source = vault_source
        self._vault_key = vault_key
        # kid (hex 32) -> key (hex 32)
        self._keys: Dict[str, str] = {}
        # slug / channel_id -> kid
        self._slug_to_kid: Dict[str, str] = {}
        self._chid_to_kid: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._loaded = False
        self._version = 0
        self._vault_path: Optional[Path] = None
        self.load()

    def _embedded_vault_path(self) -> Optional[Path]:
        candidate = Path(__file__).resolve().parent.parent / "data" / "flow_keys_vault.json"
        return candidate if candidate.is_file() else None

    def _persist_embedded_if_missing(self, embedded: Path, target: Path) -> bool:
        if target.is_file() or not embedded.is_file():
            return False
        try:
            atomic_write_bytes(target, embedded.read_bytes(), mode=0o600)
            log_info(f"Bóveda ClearKey Flow embebida persistida en perfil: {target.name}")
            return True
        except Exception as exc:
            log_warn(f"Aviso persistiendo bóveda ClearKey Flow embebida: {exc}")
            return False

    def _effective_source_and_key(self) -> Tuple[str, str]:
        source = (self._vault_source or get_addon_setting("vault_source", "")).strip()
        vault_key = (self._vault_key or get_addon_setting("vault_key", "")).strip()
        return source, vault_key

    def _sync_remote_unlocked(self, source: str, vault_key: str, *, force: bool = False) -> bool:
        if not source.lower().startswith("https://"):
            return False
        target = get_addon_profile_dir() / "flow_keys_vault.json"
        try:
            from .snapshot_sync import sync_flow_keys_vault

            return bool(
                sync_flow_keys_vault(
                    source,
                    target,
                    dat_key=vault_key,
                    use_etag=not force,
                    max_bytes=VAULT_MAX_BYTES,
                )
            )
        except Exception as exc:
            log_warn(f"Aviso sincronizando bóveda ClearKey Flow remota: {exc}")
            return False

    def sync_remote(self, force: bool = False) -> bool:
        """Fetch remote HTTPS Flow ClearKey vault and reload in-memory keys if updated."""
        source, vault_key = self._effective_source_and_key()
        if not source.lower().startswith("https://"):
            return False
        updated = self._sync_remote_unlocked(source, vault_key, force=force)
        if updated:
            self.load(force=True, sync_remote=False)
        return updated

    def _find_vault_file(self) -> Optional[Path]:
        if self._custom_path and self._custom_path.is_file():
            return self._custom_path

        candidates = [get_addon_profile_dir() / "flow_keys_vault.json"]
        try:
            candidates.append(Path.home() / ".flow_cache" / "flow_keys_vault.json")
        except (RuntimeError, OSError):
            pass
        for p in candidates:
            if p.is_file():
                return p
        return None

    def _parse_and_publish(self, data: Any, vault_path: Optional[Path]) -> int:
        raw_keys = data.get("keys", {}) if isinstance(data, dict) else {}
        if not isinstance(raw_keys, dict):
            return 0
        new_keys: Dict[str, str] = {}
        new_slug_to_kid: Dict[str, str] = {}
        new_chid_to_kid: Dict[str, str] = {}
        best_slug_rank: Dict[str, Tuple[int, str, str]] = {}
        best_chid_rank: Dict[str, Tuple[int, str, str]] = {}
        count = 0

        def _register(
            target_map: Dict[str, str],
            rank_map: Dict[str, Tuple[int, str, str]],
            key_id: str,
            kid: str,
            rank: Tuple[int, str, str],
        ) -> None:
            prev = rank_map.get(key_id)
            if prev is None or rank > prev or (rank == prev and not rank[1] and not rank[2]):
                target_map[key_id] = kid
                rank_map[key_id] = rank

        for kid_raw, entry in raw_keys.items():
            kid = str(kid_raw).replace("-", "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{32}", kid):
                continue
            if isinstance(entry, dict):
                key = (entry.get("key") or "").strip().lower()
                if not re.fullmatch(r"[0-9a-f]{32}", key):
                    continue
                new_keys[kid] = key
                count += 1
                rank = _entry_rank(entry)
                ch_id = entry.get("channel_id")
                if isinstance(ch_id, str) and ch_id.strip():
                    for v in _identifier_variants(ch_id):
                        _register(new_chid_to_kid, best_chid_rank, v, kid, rank)
                        _register(new_slug_to_kid, best_slug_rank, v, kid, rank)
                name = entry.get("name")
                if isinstance(name, str) and name.strip():
                    for v in _identifier_variants(name):
                        _register(new_slug_to_kid, best_slug_rank, v, kid, rank)
                aliases = entry.get("aliases")
                if isinstance(aliases, list):
                    for alias in aliases:
                        for v in _identifier_variants(str(alias)):
                            _register(new_slug_to_kid, best_slug_rank, v, kid, rank)
            elif isinstance(entry, str):
                key = entry.strip().lower()
                if re.fullmatch(r"[0-9a-f]{32}", key):
                    new_keys[kid] = key
                    count += 1

        if count == 0 and self._keys:
            return 0

        # Publicación atómica para lecturas lock-free concurrentes.
        self._keys = new_keys
        self._slug_to_kid = new_slug_to_kid
        self._chid_to_kid = new_chid_to_kid
        self._vault_path = vault_path
        self._loaded = True
        self._version += 1
        del data, raw_keys
        gc.collect()
        log_info(f"Bóveda ClearKey Flow cargada: {count} claves")
        return count

    def load(self, force: bool = False, *, sync_remote: bool = True) -> int:
        with self._lock:
            if self._loaded and not force:
                return len(self._keys)

            source, vault_key = self._effective_source_and_key()
            is_https = source.lower().startswith("https://")

            if is_https:
                if sync_remote:
                    self._sync_remote_unlocked(source, vault_key, force=False)
                synced_path = get_addon_profile_dir() / "flow_keys_vault.json"
                embedded = self._embedded_vault_path()
                if not synced_path.is_file() and embedded is not None:
                    self._persist_embedded_if_missing(embedded, synced_path)
                candidates: List[Path] = []
                if synced_path.is_file():
                    candidates.append(synced_path)
                if embedded is not None and embedded not in candidates:
                    candidates.append(embedded)
                for candidate in candidates:
                    try:
                        with open(candidate, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        count = self._parse_and_publish(data, candidate)
                        if count > 0:
                            return count
                    except Exception as exc:
                        log_warn(f"Error cargando bóveda ClearKey Flow desde {candidate.name}: {exc}")
                log_warn("No se encontró bóveda ClearKey Flow válida tras sincronización remota")
                return 0

            if not source and not self._custom_path:
                profile_vault = get_addon_profile_dir() / "flow_keys_vault.json"
                embedded = self._embedded_vault_path()
                if not profile_vault.is_file() and embedded is not None:
                    self._persist_embedded_if_missing(embedded, profile_vault)

            vault_path = self._find_vault_file() if not source else None
            if not vault_path and not source:
                log_warn("No se encontró archivo de bóveda ClearKey Flow")
                return 0

            try:
                if source:
                    data = json.loads(fetch_external_asset(source, max_bytes=VAULT_MAX_BYTES).decode("utf-8"))
                else:
                    with open(vault_path, "r", encoding="utf-8") as f:
                        data = json.load(f)

                return self._parse_and_publish(data, vault_path)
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
        chid_to_kid = self._chid_to_kid

        if clean_id in keys:
            return f"{clean_id}:{keys[clean_id]}"

        # Buscar si es un slug o channel_id
        kid = slug_to_kid.get(raw_id) or slug_to_kid.get(clean_id)
        if kid and kid in keys:
            return f"{kid}:{keys[kid]}"

        for v in _identifier_variants(kid_or_identifier):
            kid = chid_to_kid.get(v)
            if kid and kid in keys:
                return f"{kid}:{keys[kid]}"
            kid = slug_to_kid.get(v)
            if kid and kid in keys:
                return f"{kid}:{keys[kid]}"
        return None

    def get_kodiprop(self, kid_or_identifier: str) -> Optional[str]:
        """Genera la propiedad Kodi para InputStream Adaptive."""
        ck = self.get_clearkey_hex(kid_or_identifier)
        if ck:
            return f"#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|{ck}"
        return None

    def get_clearkey_hex_for_channel(
        self,
        slug: str,
        seed_rel: str = "",
        channel_id: str = "",
        canonical_name: str = "",
        key_id: str = "",
    ) -> Optional[str]:
        """Resuelve '<kid_hex>:<key_hex>' para un canal sin bloquear lecturas.

        ``key_id`` es el ``default_KID`` público del MPD (32 hex, sin clave).
        Cuando está presente y existe en la bóveda se resuelve en O(1) antes de
        cualquier búsqueda por ``channel_id``/slug/nombre. Si viene vacío o no
        existe, se conserva intacto el comportamiento histórico.
        """
        keys = self._keys
        if key_id:
            clean_kid = str(key_id).replace("-", "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{32}", clean_kid):
                key = keys.get(clean_kid)
                if key:
                    return f"{clean_kid}:{key}"

        chid_to_kid = self._chid_to_kid
        slug_to_kid = self._slug_to_kid

        effective_chid = (channel_id or "").strip() or extract_cdn_channel_id(seed_rel)
        if effective_chid:
            for v in _identifier_variants(effective_chid):
                kid = chid_to_kid.get(v)
                if kid and kid in keys:
                    return f"{kid}:{keys[kid]}"

        if slug:
            ck = self.get_clearkey_hex(slug)
            if ck:
                return ck

        if canonical_name:
            for v in _identifier_variants(canonical_name):
                kid = slug_to_kid.get(v)
                if kid and kid in keys:
                    return f"{kid}:{keys[kid]}"

        return None

    def get_kodiprop_for_channel(
        self,
        slug: str,
        seed_rel: str = "",
        channel_id: str = "",
        canonical_name: str = "",
        key_id: str = "",
    ) -> Optional[str]:
        """Genera la propiedad Kodi ClearKey para un canal usando múltiples identificadores."""
        ck = self.get_clearkey_hex_for_channel(
            slug,
            seed_rel=seed_rel,
            channel_id=channel_id,
            canonical_name=canonical_name,
            key_id=key_id,
        )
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
    payload = json.loads(fetch_external_asset(source, max_bytes=VAULT_MAX_BYTES, verify_tls=True).decode("utf-8"))
    raw = payload.get("keys", {}) if isinstance(payload, dict) else {}
    clean = {"keys": {}}
    for kid_raw, entry in raw.items() if isinstance(raw, dict) else []:
        kid = str(kid_raw).replace("-", "").lower()
        key = entry.get("key", "") if isinstance(entry, dict) else entry
        key = str(key).strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}", kid) and re.fullmatch(r"[0-9a-f]{32}", key):
            item = {"key": key}
            if isinstance(entry, dict):
                for field in ("channel_id", "name", "source", "first_seen", "last_verified"):
                    value = entry.get(field)
                    if isinstance(value, str) and value.strip():
                        item[field] = value.strip()[:128]
                aliases = entry.get("aliases")
                if isinstance(aliases, list):
                    clean_aliases = [str(a).strip() for a in aliases if a is not None and str(a).strip()]
                    if clean_aliases:
                        item["aliases"] = clean_aliases
            clean["keys"][kid] = item
    destination = Path(target_dir) if target_dir else get_addon_profile_dir()
    path = destination / "flow_keys_vault.json"
    atomic_write_bytes(path, json.dumps(clean, separators=(",", ":")).encode("utf-8"), mode=0o600)
    total = len(clean["keys"])
    del payload, raw, clean
    gc.collect()
    return total, path


def get_default_vault() -> FlowKeyVault:
    global _default_vault
    with _vault_lock:
        if _default_vault is None:
            _default_vault = FlowKeyVault()
        return _default_vault
