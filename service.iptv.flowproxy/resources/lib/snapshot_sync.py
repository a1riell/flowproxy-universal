"""Clean-room remote snapshot synchronization helpers for FlowProxy Universal.

Supports plain JSON and optional XOR-SHA256 obfuscated ``.dat`` snapshots
from local paths, HTTPS endpoints, or GitHub Gist API URLs with
``#filename`` fragments and ETag ``304`` caching. Never logs URLs, keys,
or credential payloads.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import threading
from typing import Any, Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .fs_utils import atomic_write_bytes
from .lan_mirror import (
    build_lan_mirror_url,
    open_lan_mirror_url,
    record_mirror_failure,
    record_mirror_success,
)
from .utils import (
    create_verified_ssl_context,
    fetch_external_asset,
    log_info,
    log_warn,
    normalize_iso_timestamp,
)

_ETAG_LOCK = threading.Lock()
_ETAG_CACHE: Dict[str, str] = {}
_ETAG_CACHE_MAX_ENTRIES = 128
_MAX_SNAPSHOT_BYTES = 512 * 1024
_MAX_VAULT_BYTES = 8 * 1024 * 1024

# Sentinels internos del intento de mirror LAN (nunca se exponen al caller).
_MIRROR_NOT_MODIFIED = object()
_MIRROR_UNAVAILABLE = object()


def clear_etag_cache() -> None:
    """Clear the in-memory HTTP ETag cache (mainly for tests)."""
    with _ETAG_LOCK:
        _ETAG_CACHE.clear()


def _parse_json_dict(raw_bytes: bytes) -> Dict[str, Any]:
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict) or not parsed:
        raise ValueError("El snapshot no es un objeto JSON válido")
    return parsed


def decode_snapshot_payload(raw: bytes, dat_key: str = "") -> Dict[str, Any]:
    """Decode a plain JSON or optional XOR-SHA256 base64 ``.dat`` snapshot."""
    data = bytes(raw or b"")
    if not data.strip():
        raise ValueError("Payload de snapshot vacío")

    key = str(dat_key or "")
    if not key:
        return _parse_json_dict(data)

    key_bytes = hashlib.sha256(key.encode("utf-8")).digest()
    key_len = len(key_bytes)
    try:
        decoded_b64 = base64.b64decode(data.strip(), validate=True)
        plain = bytes(b ^ key_bytes[idx % key_len] for idx, b in enumerate(decoded_b64))
        return _parse_json_dict(plain)
    except Exception:
        if data.lstrip().startswith(b"{"):
            return _parse_json_dict(data)
        raise ValueError("No se pudo decodificar el snapshot cifrado")


def _https_get_json_with_etag(
    url: str,
    *,
    accept: str,
    timeout: float,
    use_etag: bool,
    max_bytes: int,
    cache_key: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    headers = {
        "User-Agent": "FlowProxy/2",
        "Accept": accept,
    }
    etag_key = str(cache_key or url)
    if use_etag:
        with _ETAG_LOCK:
            cached_etag = _ETAG_CACHE.get(etag_key)
        if cached_etag:
            headers["If-None-Match"] = cached_etag

    ctx = create_verified_ssl_context()
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=float(timeout), context=ctx) as resp:
            status = getattr(resp, "status", getattr(resp, "code", 200))
            if int(status) == 304:
                return None
            etag = resp.headers.get("ETag") if getattr(resp, "headers", None) else None
            raw = resp.read(int(max_bytes) + 1)
            if len(raw) > int(max_bytes):
                raise ValueError("Snapshot remoto demasiado grande")
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Respuesta JSON de snapshot inválida")
            if etag:
                with _ETAG_LOCK:
                    _ETAG_CACHE[etag_key] = str(etag)
                    while len(_ETAG_CACHE) > _ETAG_CACHE_MAX_ENTRIES:
                        _ETAG_CACHE.pop(next(iter(_ETAG_CACHE)))
            return parsed
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            try:
                exc.close()
            except Exception:
                pass
            return None
        raise


def _fetch_snapshot_via_mirror(
    mirror_url: str,
    *,
    etag_key: str,
    dat_key: str,
    timeout: float,
    use_etag: bool,
    max_bytes: int,
):
    """GET al mirror LAN del snapshot (sin redirects, timeout acotado).

    Devuelve el dict decodificado, ``_MIRROR_NOT_MODIFIED`` cuando el mirror
    responde ``304`` o propaga la excepción para que el llamador caiga al
    flujo HTTPS/Gist existente.
    """
    headers = {
        "User-Agent": "FlowProxy/2",
        "Accept": "application/json, */*;q=0.1",
    }
    if use_etag:
        with _ETAG_LOCK:
            cached_etag = _ETAG_CACHE.get(etag_key)
        if cached_etag:
            headers["If-None-Match"] = cached_etag

    try:
        response = open_lan_mirror_url(
            mirror_url,
            headers=headers,
            timeout=min(float(timeout), 3.0),
        )
    except urllib.error.HTTPError as exc:
        if int(getattr(exc, "code", 0) or 0) == 304:
            try:
                exc.close()
            except Exception:
                pass
            return _MIRROR_NOT_MODIFIED
        raise

    with response as resp:
        status = getattr(resp, "status", getattr(resp, "code", 200))
        if int(status) == 304:
            return _MIRROR_NOT_MODIFIED
        etag = resp.headers.get("ETag") if getattr(resp, "headers", None) else None
        raw = resp.read(int(max_bytes) + 1)
        if len(raw) > int(max_bytes):
            raise ValueError("Snapshot remoto demasiado grande")
        parsed = decode_snapshot_payload(raw, dat_key=dat_key)
        if etag:
            with _ETAG_LOCK:
                _ETAG_CACHE[etag_key] = str(etag)
                while len(_ETAG_CACHE) > _ETAG_CACHE_MAX_ENTRIES:
                    _ETAG_CACHE.pop(next(iter(_ETAG_CACHE)))
        return parsed


def _is_github_gist_api_source(parsed: urllib.parse.SplitResult) -> bool:
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "").lower() == "api.github.com"
        and parsed.path.startswith("/gists/")
        and bool(parsed.fragment)
    )


def fetch_remote_snapshot(
    source: str,
    dat_key: str = "",
    *,
    max_bytes: int = _MAX_SNAPSHOT_BYTES,
    timeout: float = 15.0,
    use_etag: bool = True,
) -> Optional[Dict[str, Any]]:
    """Fetch and decode a remote/local snapshot, returning ``None`` on 304."""
    raw_source = str(source or "").strip()
    if not raw_source:
        return None
    parsed = urllib.parse.urlsplit(raw_source)
    if parsed.scheme == "http":
        raise ValueError("Solo se permiten fuentes HTTPS")

    # Intento opcional del mirror LAN antes de cualquier descarga HTTPS/Gist.
    try:
        mirror_url = build_lan_mirror_url(raw_source)
    except Exception:
        mirror_url = None
    if mirror_url is not None:
        try:
            mirrored = _fetch_snapshot_via_mirror(
                mirror_url,
                etag_key=f"lan:{raw_source}",
                dat_key=dat_key,
                timeout=timeout,
                use_etag=use_etag,
                max_bytes=max_bytes,
            )
        except Exception:
            record_mirror_failure()
            mirrored = _MIRROR_UNAVAILABLE
        if mirrored is _MIRROR_NOT_MODIFIED:
            record_mirror_success()
            return None
        if mirrored is not _MIRROR_UNAVAILABLE:
            record_mirror_success()
            return mirrored

    if _is_github_gist_api_source(parsed):
        api_url = urllib.parse.urlunsplit(parsed._replace(fragment=""))
        filename = urllib.parse.unquote(parsed.fragment)
        meta = _https_get_json_with_etag(
            api_url,
            accept="application/vnd.github+json",
            timeout=timeout,
            use_etag=use_etag,
            max_bytes=max(int(max_bytes) + 256 * 1024, 2 * 1024 * 1024),
            cache_key=raw_source,
        )
        if meta is None:
            return None
        files = meta.get("files")
        if not isinstance(files, dict) or filename not in files:
            raise ValueError("Archivo de snapshot ausente en respuesta remota")
        file_obj = files.get(filename)
        if not isinstance(file_obj, dict):
            raise ValueError("Descriptor de archivo de snapshot inválido")
        content = file_obj.get("content")
        if isinstance(content, str) and content and not bool(file_obj.get("truncated")):
            return decode_snapshot_payload(content.encode("utf-8"), dat_key=dat_key)
        raw_url = str(file_obj.get("raw_url") or "").strip()
        if not raw_url.lower().startswith("https://"):
            raise ValueError("raw_url de snapshot debe usar HTTPS")
        raw_bytes = fetch_external_asset(
            raw_url, max_bytes=max_bytes, verify_tls=True, timeout=timeout
        )
        return decode_snapshot_payload(raw_bytes, dat_key=dat_key)

    raw_bytes = fetch_external_asset(
        raw_source, max_bytes=max_bytes, verify_tls=True, timeout=timeout
    )
    return decode_snapshot_payload(raw_bytes, dat_key=dat_key)


def _read_existing_json_dict(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.is_file():
            return None
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _disney_rank(doc: Dict[str, Any]) -> tuple[int, float]:
    try:
        gen = int(doc.get("token_generation") or 0)
    except (TypeError, ValueError):
        gen = 0
    try:
        exp = float(doc.get("expires_at") or doc.get("exp") or 0.0)
    except (TypeError, ValueError):
        exp = 0.0
    return (gen, exp)


def sync_disney_session_snapshot(
    profile_dir: Path, source: str, dat_key: str = ""
) -> bool:
    """Sync a public Disney+ snapshot (never accepts ``refresh_token``)."""
    target = Path(profile_dir) / "disney_session.json"
    data = fetch_remote_snapshot(source, dat_key=dat_key, use_etag=target.is_file())
    if data is None:
        return False
    if bool(data.get("refresh_token")):
        log_warn("Snapshot Disney+ rechazado por incluir credencial privada")
        return False
    access_token = str(data.get("access_token") or "").strip()
    if not access_token:
        return False

    existing = _read_existing_json_dict(target)
    if existing is not None:
        remote_gen, remote_exp = _disney_rank(data)
        local_gen, local_exp = _disney_rank(existing)
        local_access = str(existing.get("access_token") or "").strip()
        same_rank = (remote_gen, remote_exp) <= (local_gen, local_exp)
        token_changed_and_not_older = (
            access_token != local_access and remote_exp >= local_exp
        )
        if same_rank and not token_changed_and_not_older:
            return False

    out_doc = dict(data)
    out_doc["coordinator_managed"] = True
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, payload, mode=0o600)
    log_info("Snapshot Disney+ actualizado desde fuente remota")
    return True


def sync_flow_credentials_snapshot(
    target_path: Path, source: str, dat_key: str = ""
) -> bool:
    """Sync Flow device credentials atomically without downgrading newer local ones."""
    target = Path(target_path)
    data = fetch_remote_snapshot(source, dat_key=dat_key, use_etag=target.is_file())
    if data is None:
        return False

    udt = str(data.get("userDeviceToken") or "").strip()
    profile = str(data.get("profile") or "").strip()
    device_info = data.get("deviceInfo")
    if not udt or not profile or not isinstance(device_info, dict):
        raise ValueError("Snapshot de credenciales Flow incompleto")

    existing = _read_existing_json_dict(target)
    if existing is not None:
        same_core = (
            str(existing.get("userDeviceToken") or "") == udt
            and str(existing.get("deviceId") or "") == str(data.get("deviceId") or "")
            and str(existing.get("categories") or "") == str(data.get("categories") or "")
            and str(existing.get("captured_at") or "") == str(data.get("captured_at") or "")
        )
        if same_core:
            return False
        remote_cap = str(data.get("captured_at") or "").strip()
        local_cap = str(existing.get("captured_at") or "").strip()
        if remote_cap and local_cap and remote_cap < local_cap:
            return False

    out_doc = dict(data)
    out_doc["coordinator_managed"] = True
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, payload, mode=0o600)
    log_info("Credenciales Flow sincronizadas desde fuente remota")
    return True


DGO_PUBLIC_SESSION_ALLOWED_KEYS = frozenset({
    "id_token", "exp", "expires_at", "device_id",
    "client_id", "client_version", "app", "environment",
    "token_generation", "captured_at",
})
DGO_FORBIDDEN_SNAPSHOT_KEYS = frozenset({
    "refresh_token", "profile_token", "oauth_basic_auth", "oauth_api_key",
    "tbx" + "_basic_auth", "tbx" + "_api_key", "password", "authorization",
})


def _parse_captured_ts(raw: Any) -> float:
    if raw is None or raw == "":
        return 0.0
    if isinstance(raw, (int, float)):
        return float(raw)
    s = str(raw).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        import datetime as _dt
        dt_val = _dt.datetime.fromisoformat(normalize_iso_timestamp(s))
        if dt_val.tzinfo is None:
            dt_val = dt_val.replace(tzinfo=_dt.timezone.utc)
        return dt_val.timestamp()
    except (TypeError, ValueError):
        return 0.0


def _dgo_session_rank(doc: Dict[str, Any]) -> Tuple[int, float, float]:
    try:
        gen = int(doc.get("token_generation") or 0)
    except (TypeError, ValueError):
        gen = 0
    try:
        exp = float(doc.get("expires_at") or doc.get("exp") or 0.0)
    except (TypeError, ValueError):
        exp = 0.0
    cap = _parse_captured_ts(doc.get("captured_at"))
    return (gen, exp, cap)


def sync_dgo_session_snapshot(
    profile_dir: Path,
    source: str,
    dat_key: str = "",
    *,
    timeout: float = 10.0,
    use_etag: bool = True,
) -> bool:
    """Descarga snapshot público DGO (JSON plano o XOR-SHA256 .dat).

    Rechaza fail-closed si aparece ``refresh_token`` o cualquier clave
    prohibida/fuera de allowlist. Anti-downgrade por
    ``(token_generation, expires_at, captured_at)``.
    Escribe atómicamente ``0o600`` en ``profile_dir / 'dgo_session.json'``.
    """
    target = Path(profile_dir) / "dgo_session.json"
    data = fetch_remote_snapshot(
        source, dat_key=dat_key, timeout=timeout, use_etag=bool(use_etag and target.is_file())
    )
    if data is None:
        return False

    for key in data:
        key_str = str(key)
        if (
            key_str.lower() in DGO_FORBIDDEN_SNAPSHOT_KEYS
            or key_str not in DGO_PUBLIC_SESSION_ALLOWED_KEYS
        ):
            log_warn("Snapshot DGO rechazado por incluir clave prohibida o fuera de allowlist")
            return False

    id_token = str(data.get("id_token") or "").strip()
    if not id_token:
        return False

    existing = _read_existing_json_dict(target)
    if existing is not None:
        r_gen, r_exp, r_cap = _dgo_session_rank(data)
        l_gen, l_exp, l_cap = _dgo_session_rank(existing)
        local_token = str(existing.get("id_token") or "").strip()
        same_or_older = (r_gen, r_exp, r_cap) <= (l_gen, l_exp, l_cap)
        token_changed_and_not_older = (
            id_token != local_token
            and r_gen >= l_gen
            and r_exp >= l_exp
            and (not r_cap or not l_cap or r_cap >= l_cap)
        )
        strictly_newer_exp = r_exp > (l_exp + 300.0)
        if same_or_older and not token_changed_and_not_older and not strictly_newer_exp:
            return False

    out_doc = dict(data)
    out_doc["coordinator_managed"] = True
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, payload, mode=0o600)
    log_info("Snapshot DGO actualizado desde fuente remota")
    return True


def sync_dgo_keys_vault(
    profile_dir: Path,
    source: str,
    dat_key: str = "",
    *,
    timeout: float = 12.0,
    use_etag: bool = True,
    max_bytes: int = _MAX_VAULT_BYTES,
) -> bool:
    """Descarga bóveda ClearKey DGO externa (JSON plano o XOR-SHA256 .dat).

    Rechaza si contiene ``refresh_token`` o ``id_token``. Exige dict con clave
    ``keys`` (dict no vacío). Anti-downgrade por ``updated_at`` / cantidad.
    Escribe ``0o600`` en ``profile_dir / 'dgo_keys_vault.json'``.
    """
    target = Path(profile_dir) / "dgo_keys_vault.json"
    data = fetch_remote_snapshot(
        source,
        dat_key=dat_key,
        max_bytes=max_bytes,
        timeout=timeout,
        use_etag=bool(use_etag and target.is_file()),
    )
    if data is None:
        return False

    for key in data:
        key_low = str(key).lower()
        if key_low in DGO_FORBIDDEN_SNAPSHOT_KEYS or key_low == "id_token":
            log_warn("Bóveda DGO rechazada por incluir credenciales de sesión")
            return False

    keys = data.get("keys")
    if not isinstance(keys, dict) or not keys:
        return False

    existing = _read_existing_json_dict(target)
    out_doc = dict(data)
    out_doc["coordinator_managed"] = True
    if existing is not None:
        existing_keys = existing.get("keys") if isinstance(existing.get("keys"), dict) else {}
        r_upd = str(data.get("updated_at") or "").strip()
        l_upd = str(existing.get("updated_at") or "").strip()
        if r_upd and l_upd and r_upd < l_upd:
            return False
        if (not r_upd or not l_upd or r_upd == l_upd) and len(keys) < len(existing_keys):
            return False
        if data == existing or out_doc == existing:
            return False

    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, payload, mode=0o600)
    log_info("Bóveda ClearKey DGO actualizada desde fuente remota")
    return True


FLOW_VAULT_FORBIDDEN_KEYS = frozenset({
    "refresh_token",
    "id_token",
    "access_token",
    "userdevicetoken",
    "profile_token",
    "oauth_basic_auth",
    "oauth_api_key",
})
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


def _validate_flow_vault_keys(keys: Any) -> bool:
    """Validate that ``keys`` is a non-empty dict where every entry is a dict with valid 32-hex ``key``."""
    if not isinstance(keys, dict) or not keys:
        return False
    for kid_raw, entry in keys.items():
        kid = str(kid_raw).replace("-", "").strip().lower()
        if not _HEX32_RE.match(kid):
            return False
        if not isinstance(entry, dict):
            return False
        key_val = str(entry.get("key") or "").strip().lower()
        if not _HEX32_RE.match(key_val):
            return False
    return True


def sync_flow_keys_vault(
    source: str,
    target_path: Path,
    dat_key: str = "",
    *,
    use_etag: bool = True,
    timeout: float = 12.0,
    max_bytes: int = _MAX_VAULT_BYTES,
) -> bool:
    """Descarga bóveda ClearKey Flow remota (JSON plano o XOR-SHA256 .dat).

    Rechaza fail-closed si contiene material de sesión (``refresh_token``,
    ``id_token``, ``access_token``, ``userDeviceToken``, ``profile_token``,
    ``oauth_basic_auth``, ``oauth_api_key``). Exige dict ``keys`` no vacío
    donde cada entrada sea un dict con ``key`` hex de 32 caracteres.
    Aplica guarda anti-downgrade por ``updated_at`` (ISO/epoch) o cantidad
    de claves cuando ``updated_at`` falta o coincide.
    Escribe atómicamente con modo ``0o600`` en ``target_path``.
    """
    target = Path(target_path)
    data = fetch_remote_snapshot(
        source,
        dat_key=dat_key,
        max_bytes=max_bytes,
        timeout=timeout,
        use_etag=bool(use_etag and target.is_file()),
    )
    if data is None:
        return False

    for key in data:
        if str(key).lower() in FLOW_VAULT_FORBIDDEN_KEYS:
            log_warn("Bóveda ClearKey Flow rechazada por incluir credenciales de sesión")
            return False

    keys = data.get("keys")
    if not _validate_flow_vault_keys(keys):
        log_warn("Bóveda ClearKey Flow rechazada por estructura de claves inválida")
        return False

    existing = _read_existing_json_dict(target)
    out_doc = dict(data)
    out_doc["coordinator_managed"] = True
    if existing is not None:
        existing_keys = existing.get("keys") if isinstance(existing.get("keys"), dict) else {}
        r_raw_upd = str(data.get("updated_at") or "").strip()
        l_raw_upd = str(existing.get("updated_at") or "").strip()
        r_ts = _parse_captured_ts(data.get("updated_at"))
        l_ts = _parse_captured_ts(existing.get("updated_at"))
        if r_ts and l_ts:
            if r_ts < l_ts:
                return False
            if r_ts == l_ts and len(keys) < len(existing_keys):
                return False
        elif r_raw_upd and l_raw_upd and r_raw_upd < l_raw_upd:
            return False
        elif (not r_raw_upd or not l_raw_upd or r_raw_upd == l_raw_upd) and len(keys) < len(existing_keys):
            return False
        if data == existing or out_doc == existing:
            return False

    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    atomic_write_bytes(target, payload, mode=0o600)
    log_info("Bóveda ClearKey Flow actualizada desde fuente remota")
    return True

