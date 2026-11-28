"""
Módulo principal FlowProxy: Resolución de tokens JWT Flow,
reescritura de MPD e inyección de ClearKey.
Telecom Flow Argentina exclusivamente.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import datetime
import email.utils
import http.client
import json
import logging
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple
import urllib.parse
import xml.etree.ElementTree as ET

try:
    import xbmcaddon  # type: ignore[import-not-found]
except ImportError:
    xbmcaddon = None  # type: ignore[assignment]

from .flow_keys import get_default_vault
from .fs_utils import atomic_write_bytes
from .utils import (HttpKeepAlivePool, create_insecure_ssl_context,
                    fetch_external_asset, get_addon_profile_dir,
                    get_addon_setting, log_warn)
try:
    from .device_profile import get_device_profile, resolve_bool_with_profile
except ImportError:
    get_device_profile = None
    def resolve_bool_with_profile(value, default):
        return default if str(value).lower() == "auto" else str(value).lower() in ("true", "1", "yes")

logger = logging.getLogger("flowproxy_core")

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36"
REDIRECT_CODES = (301, 302, 307, 308)
_TOKEN_RX = re.compile(r"(tok_[A-Za-z0-9_\-\.]+)")
_DASH_NAMESPACE = "urn:mpeg:dash:schema:mpd:2011"
_CLOCK_SKEW_MIN_EPOCH = 1_700_000_000.0  # 2023-11-14: por debajo, reloj manifiestamente desfasado
_EXTREME_SKEW_SECONDS = 86400.0  # >24 h de diferencia => desfase extremo, no expiración normal
_SKEW_FALLBACK_TTL_SECONDS = 300.0
_ORIGIN_HEADER = "https://portal.app.flow.com.ar"
_REFERER_HEADER = "https://portal.app.flow.com.ar/"
FHD_CACHE_MAX_ENTRIES = 512


def import_flow_credentials_from_source(source: str, target_dir: Optional[Path] = None) -> Path:
    """Validate and atomically store optional Flow credentials without logging them."""
    data = fetch_external_asset(source, max_bytes=512 * 1024, verify_tls=True)
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Credenciales Flow inválidas")
    destination = Path(target_dir) if target_dir else get_addon_profile_dir()
    path = destination / "flow_credentials.json"
    atomic_write_bytes(path, json.dumps(parsed, separators=(",", ":")).encode("utf-8"), mode=0o600)
    return path


def safe_host(url: str) -> str:
    """Devuelve únicamente el host de una URL para proteger privacidad en logs."""
    try:
        return urllib.parse.urlsplit(url).netloc or "<host-desconocido>"
    except Exception:
        return "<host-desconocido>"


def strip_content_protection(mpd_bytes: bytes, remote_url: str) -> bytes:
    """
    Devuelve un MPD sin elementos <ContentProtection> (sin cifrado) y con
    <BaseURL> absoluto. Si el XML no se puede parsear, retorna los bytes
    originales sin modificar.
    """
    try:
        root = ET.fromstring(mpd_bytes)
    except ET.ParseError:
        return mpd_bytes

    # Mantener el namespace DASH por defecto (sin prefijos ns0:) al serializar.
    ET.register_namespace("", _DASH_NAMESPACE)

    for parent in root.iter():
        for child in list(parent):
            if child.tag.rsplit("}", 1)[-1] == "ContentProtection":
                parent.remove(child)

    base_elements = [
        elem for elem in root.iter()
        if elem.tag.rsplit("}", 1)[-1] == "BaseURL"
    ]
    if base_elements:
        for elem in base_elements:
            text = (elem.text or "").strip()
            if text:
                elem.text = urllib.parse.urljoin(remote_url, text)
    else:
        ns_match = re.match(r"^\{(.+)\}$", root.tag)
        base_tag = f"{{{ns_match.group(1)}}}BaseURL" if ns_match else "BaseURL"
        base_elem = ET.Element(base_tag)
        base_elem.text = urllib.parse.urljoin(remote_url, ".")
        root.insert(0, base_elem)

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _cdn_now_from_headers(headers) -> Optional[float]:
    """Extrae un epoch UTC de la cabecera Date de la CDN, si es válida."""
    raw = headers.get("Date") if headers else None
    if not raw:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(raw)
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return float(parsed.timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


class FlowProxyResolver:
    """Resuelve dinámicamente streams de Flow negociando tokens JWT contra el CDN."""

    SAFETY_MARGIN_SECONDS = 180.0
    MAX_TOKEN_LIFETIME_SECONDS = 7 * 24 * 3600
    FALLBACK_TTL_SECONDS = 900.0
    FHD_NEGATIVE_TTL_SECONDS = 1800.0
    FHD_POSITIVE_TTL_SECONDS = 6 * 3600.0
    FHD_PROBE_MAX_BYTES = 65536
    FHD_CACHE_MAX_ENTRIES = FHD_CACHE_MAX_ENTRIES

    DEFAULT_CACHE_TTL_HOURS = 1.0

    def __init__(
        self,
        cache_ttl_seconds: Optional[float] = None,
        prefer_fhd_wl: Optional[bool] = None,
        local_logos_only: Optional[bool] = None,
    ):
        self._explicit_cache_ttl: Optional[float] = (
            float(cache_ttl_seconds) if cache_ttl_seconds is not None else None
        )
        self._explicit_prefer_fhd_wl: Optional[bool] = (
            bool(prefer_fhd_wl) if prefer_fhd_wl is not None else None
        )
        self._explicit_local_logos_only: Optional[bool] = (
            bool(local_logos_only) if local_logos_only is not None else None
        )
        self.cache_ttl: float = (
            self._explicit_cache_ttl
            if self._explicit_cache_ttl is not None
            else self.DEFAULT_CACHE_TTL_HOURS * 3600.0
        )
        self.prefer_fhd_wl: bool = (
            self._explicit_prefer_fhd_wl if self._explicit_prefer_fhd_wl is not None else False
        )
        self.local_logos_only: bool = (
            self._explicit_local_logos_only if self._explicit_local_logos_only is not None else False
        )
        self.device_profile = get_device_profile() if get_device_profile else None
        # slug -> (target_url, deadline_monotonic)
        self._channel_cache: Dict[str, Tuple[str, float]] = {}
        # path -> (es_fhd, deadline_monotonic) con evicción LRU
        self._fhd_cache: OrderedDict[str, Tuple[bool, float]] = OrderedDict()
        self._fhd_lock = threading.Lock()
        self._slug_locks: Dict[str, threading.Lock] = {}
        self._slug_locks_guard = threading.Lock()

        self.ssl_ctx = create_insecure_ssl_context()
        self._http_pool = HttpKeepAlivePool(
            ssl_context=self.ssl_ctx,
            max_hosts=10,
            max_per_host=4,
            idle_ttl=45.0,
        )

        self._slug_mappings: Dict[str, Dict[str, str]] = {}
        self._mappings_loaded = False
        self._mappings_version = 0
        self.load_mappings()
        self.refresh_settings()

    def refresh_settings(self) -> None:
        """Lee y cachea en memoria los settings del add-on sin consultar Kodi en cada zapping."""
        profile = self.device_profile
        prefer_fhd = getattr(profile, "prefer_fhd_wl_default", False) if profile else False
        local_logos = getattr(profile, "local_logos_only_default", False) if profile else False
        ttl_seconds = self.DEFAULT_CACHE_TTL_HOURS * 3600.0

        addon_mod = xbmcaddon if xbmcaddon is not None else sys.modules.get("xbmcaddon")
        if addon_mod is not None:
            try:
                addon = addon_mod.Addon("service.iptv.flowproxy")
                raw_fhd = addon.getSetting("prefer_fhd_wl")
                prefer_fhd = resolve_bool_with_profile(raw_fhd, prefer_fhd)
                raw_local_logos = addon.getSetting("local_logos_only")
                local_logos = resolve_bool_with_profile(raw_local_logos, local_logos)
                raw_ttl = addon.getSetting("cache_ttl_hours")
                if raw_ttl is not None and str(raw_ttl).strip():
                    hours = float(str(raw_ttl).strip())
                    if hours > 0:
                        ttl_seconds = min(24.0, hours) * 3600.0
            except Exception:
                pass

        self.prefer_fhd_wl = (
            self._explicit_prefer_fhd_wl
            if self._explicit_prefer_fhd_wl is not None
            else prefer_fhd
        )
        self.local_logos_only = (
            self._explicit_local_logos_only
            if self._explicit_local_logos_only is not None
            else local_logos
        )
        self.cache_ttl = (
            self._explicit_cache_ttl if self._explicit_cache_ttl is not None else ttl_seconds
        )
        if profile:
            self.FHD_CACHE_MAX_ENTRIES = max(1, int(getattr(profile, "fhd_cache_max_entries", 512)))
            self._http_pool.max_hosts = max(1, int(getattr(profile, "flow_pool_max_hosts", 10)))
            self._http_pool.max_per_host = max(1, int(getattr(profile, "flow_pool_max_per_host", 4)))

    def load_mappings(self) -> None:
        mappings_file = Path(__file__).resolve().parent / "slug_mappings.json"
        if mappings_file.is_file():
            try:
                with open(mappings_file, "r", encoding="utf-8") as f:
                    self._slug_mappings = json.load(f)
                self._mappings_loaded = True
                self._mappings_version += 1
            except Exception as exc:
                log_warn(f"Error cargando slug_mappings.json: {exc}")

    def get_seed_rel(self, slug: str) -> Optional[str]:
        clean_slug = slug.strip().lower()
        entry = self._slug_mappings.get(clean_slug)
        if entry and isinstance(entry, dict):
            return entry.get("seed_rel")
        return None

    @staticmethod
    def _extract_jwt_claims(location: str) -> Optional[Dict[str, Any]]:
        """Decodifica el payload JWT de la URL una sola vez sin validar firma."""
        m = _TOKEN_RX.search(location or "")
        if not m:
            return None
        raw = m.group(1)[4:]  # remueve 'tok_'
        parts = raw.split(".")
        if len(parts) < 2:
            return None
        try:
            payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
            return payload if isinstance(payload, dict) else None
        except Exception:
            return None

    @classmethod
    def extract_exp(cls, location: str) -> Optional[int]:
        """Extrae claim 'exp' del JWT en la cabecera Location sin validar firma."""
        claims = cls._extract_jwt_claims(location)
        if not claims:
            return None
        try:
            return int(str(claims.get("exp", 0)))
        except Exception:
            return None

    def _effective_ttl_from_claims(
        self, claims: Optional[Dict[str, Any]], wall_now: Optional[float] = None
    ) -> Optional[float]:
        now = time.time() if wall_now is None else float(wall_now)
        exp: Optional[int] = None
        if claims:
            try:
                exp = int(str(claims.get("exp", 0)))
            except Exception:
                exp = None
        if exp is None:
            return min(self.cache_ttl, self.FALLBACK_TTL_SECONDS)
        if exp <= now:
            logger.warning("Token Flow expirado.")
            return None
        if exp > now + self.MAX_TOKEN_LIFETIME_SECONDS:
            return min(self.cache_ttl, self.FALLBACK_TTL_SECONDS)
        remaining = exp - now - self.SAFETY_MARGIN_SECONDS
        if remaining <= 0:
            logger.warning("Token Flow vence dentro del margen de seguridad.")
            return None
        return float(min(self.cache_ttl, remaining))

    def effective_ttl(self, location: str, wall_now: Optional[float] = None) -> Optional[float]:
        claims = self._extract_jwt_claims(location)
        return self._effective_ttl_from_claims(claims, wall_now=wall_now)

    @classmethod
    def extract_iat(cls, location: str) -> Optional[int]:
        """Extrae el claim 'iat' del JWT sin validar firma (informativo)."""
        claims = cls._extract_jwt_claims(location)
        if not claims:
            return None
        try:
            return int(str(claims.get("iat", 0))) or None
        except Exception:
            return None

    def _extreme_clock_skew_from_claims(
        self, claims: Optional[Dict[str, Any]], local_now: Optional[float] = None
    ) -> bool:
        now = time.time() if local_now is None else float(local_now)
        if now < _CLOCK_SKEW_MIN_EPOCH:
            return True
        if not claims:
            return False
        try:
            exp = int(str(claims.get("exp", 0)))
        except Exception:
            return False
        if abs(now - exp) > _EXTREME_SKEW_SECONDS:
            return True
        try:
            iat = int(str(claims.get("iat", 0))) or None
        except Exception:
            iat = None
        if iat is not None and abs(exp - iat) > 30 * 86400:
            # Token con vida irracional: no es desfase de reloj, se rechaza.
            return False
        return False

    def _extreme_clock_skew(self, location: str, local_now: Optional[float] = None) -> bool:
        """
        Detecta un reloj local manifiestamente desfasado (stick sin RTC que
        arranca en 2015/1970, o reloj adelantado más de 24 h). Un token
        recién vencido (pocos minutos) NO entra aquí: sigue rechazándose.
        """
        claims = self._extract_jwt_claims(location)
        return self._extreme_clock_skew_from_claims(claims, local_now=local_now)

    @staticmethod
    def _fhd_cache_key(url: str) -> str:
        try:
            segments = [
                s for s in urllib.parse.urlsplit(url).path.split("/")
                if s and not s.startswith("tok_")
            ]
            return "/".join(segments) or url
        except Exception:
            return url

    def _probe_fhd_variant(self, fhd_url: str) -> bool:
        path_key = self._fhd_cache_key(fhd_url)
        now = time.monotonic()
        with self._fhd_lock:
            cached = self._fhd_cache.get(path_key)
            if cached is not None:
                if now < cached[1]:
                    if isinstance(self._fhd_cache, OrderedDict):
                        self._fhd_cache.move_to_end(path_key)
                    return cached[0]
                self._fhd_cache.pop(path_key, None)

        is_fhd = False
        try:
            resp = self._http_pool.request(
                "GET",
                fhd_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Range": f"bytes=0-{self.FHD_PROBE_MAX_BYTES - 1}",
                },
                timeout=3.0,
                max_bytes=self.FHD_PROBE_MAX_BYTES,
                follow_redirects=False,
            )
            body = resp.body if resp.status in (200, 206) else b""
            is_fhd = b"<MPD" in body and (
                b'height="1080"' in body
                or b'height="2160"' in body
                or b'width="1920"' in body
                or b'width="3840"' in body
            )
        except Exception:
            is_fhd = False

        ttl = self.FHD_POSITIVE_TTL_SECONDS if is_fhd else self.FHD_NEGATIVE_TTL_SECONDS
        with self._fhd_lock:
            self._fhd_cache[path_key] = (is_fhd, time.monotonic() + ttl)
            if isinstance(self._fhd_cache, OrderedDict):
                self._fhd_cache.move_to_end(path_key)
                while len(self._fhd_cache) > self.FHD_CACHE_MAX_ENTRIES:
                    self._fhd_cache.popitem(last=False)
            else:
                while len(self._fhd_cache) > self.FHD_CACHE_MAX_ENTRIES:
                    self._fhd_cache.pop(next(iter(self._fhd_cache)))
        return is_fhd

    @staticmethod
    def _restore_playback_profile(location: str, seed_rel: str, playback_rel: str) -> str:
        source = seed_rel.strip("/")
        target = playback_rel.strip("/")
        if not source or source == target:
            return location
        try:
            parsed = urllib.parse.urlsplit(location)
            candidates = [source]
            if "SA_Live_dash_cenc" in source:
                candidates.append(source.replace("SA_Live_dash_cenc", "SA_Live_dash_enc"))
            for cand in candidates:
                suffix = "/" + cand
                if parsed.path.endswith(suffix):
                    restored_path = parsed.path[:-len(cand)] + target
                    return urllib.parse.urlunsplit(parsed._replace(path=restored_path))
            return location
        except Exception:
            return location

    def _slug_lock(self, slug: str) -> threading.Lock:
        with self._slug_locks_guard:
            return self._slug_locks.setdefault(slug, threading.Lock())

    def resolve_stream(self, slug: str, rel_path: Optional[str] = None) -> str:
        clean_slug = slug.strip().lower()

        # Canales con URL directa (sin seed JWT): retornar sin tocar cache ni red.
        entry = self._slug_mappings.get(clean_slug)
        if isinstance(entry, dict) and entry.get("direct_url"):
            return str(entry["direct_url"])

        target_rel = rel_path or self.get_seed_rel(clean_slug)
        if not target_rel:
            raise ValueError(f"Canal Flow desconocido: {slug}")

        cached = self._channel_cache.get(clean_slug)
        if cached is not None:
            url, deadline = cached
            if time.monotonic() < deadline:
                return url
            self._channel_cache.pop(clean_slug, None)

        with self._slug_lock(clean_slug):
            cached = self._channel_cache.get(clean_slug)
            if cached is not None:
                url, deadline = cached
                if time.monotonic() < deadline:
                    return url
                self._channel_cache.pop(clean_slug, None)
            return self._resolve_uncached(clean_slug, target_rel)

    def _should_probe_fhd_wl(self) -> bool:
        """Indica si debe intentar promover streams a la variante FHD 1080p (_wl)."""
        return bool(self.prefer_fhd_wl)

    def _resolve_uncached(self, slug: str, rel_path: str) -> str:
        playback_rel = rel_path.lstrip("/")
        playback_rel = re.sub(
            r"SA_Live_dash_enc_(?!wl(?:/|$))[^/]+",
            "SA_Live_dash_enc",
            playback_rel,
        )
        seed_rel = re.sub(
            r"SA_Live_dash_enc(?:_[^/]+)?",
            "SA_Live_dash_cenc",
            playback_rel,
        )
        seed_url = f"https://cdn.cvattv.com.ar/{seed_rel}"
        req_headers = {"User-Agent": USER_AGENT}

        for attempt in range(2):
            try:
                resp = self._http_pool.request(
                    "HEAD",
                    seed_url,
                    headers=req_headers,
                    timeout=4.0,
                    follow_redirects=False,
                )
                if resp.status in (405, 501):
                    resp = self._http_pool.request(
                        "GET",
                        seed_url,
                        headers=req_headers,
                        timeout=4.0,
                        max_bytes=16384,
                        follow_redirects=False,
                    )
            except (http.client.HTTPException, TimeoutError, OSError) as exc:
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                logger.warning("Error resolviendo canal %s: %s", slug, exc)
                break

            if resp.status in REDIRECT_CODES:
                loc = resp.headers.get("Location") if resp.headers else None
                if loc:
                    # Un stick sin RTC puede tener el reloj muy desfasado:
                    # la fecha de la CDN es la referencia de confianza.
                    cdn_now = _cdn_now_from_headers(resp.headers)
                    claims = self._extract_jwt_claims(loc)
                    ttl = (
                        self._effective_ttl_from_claims(claims, wall_now=cdn_now)
                        if cdn_now is not None
                        else self._effective_ttl_from_claims(claims)
                    )
                    if ttl is None:
                        if cdn_now is None and self._extreme_clock_skew_from_claims(claims):
                            log_warn(
                                f"Reloj local desfasado resolviendo {slug}; "
                                f"TTL conservador de {int(_SKEW_FALLBACK_TTL_SECONDS)} s"
                            )
                            ttl = _SKEW_FALLBACK_TTL_SECONDS
                        else:
                            raise RuntimeError(f"Token Flow vencido o inválido para canal {slug}")
                    playback_url = self._restore_playback_profile(loc, seed_rel, playback_rel)
                    if (
                        self._should_probe_fhd_wl()
                        and "SA_Live_dash_enc_wl" not in playback_url
                        and "SA_Live_dash_enc/" in playback_url
                    ):
                        fhd_url = playback_url.replace("/SA_Live_dash_enc/", "/SA_Live_dash_enc_wl/")
                        if self._probe_fhd_variant(fhd_url):
                            playback_url = fhd_url
                    self._channel_cache[slug] = (playback_url, time.monotonic() + ttl)
                    return playback_url

            logger.warning("Seed %s devolvió HTTP %s", safe_host(seed_url), resp.status)
            break

        raise RuntimeError(f"No se pudo resolver redirección Flow para canal {slug}")

    def fetch_manifest_with_clearkey(self, slug: str) -> Tuple[bytes, str]:
        """Resuelve el stream, descarga el manifiesto MPD e inyecta la clave ClearKey correspondiente."""
        resolved_url = self.resolve_stream(slug)
        resp = self._http_pool.request(
            "GET",
            resolved_url,
            headers={"User-Agent": USER_AGENT},
            timeout=5.0,
            follow_redirects=True,
        )
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status} descargando MPD para {slug}")
        raw_data = resp.body

        vault = get_default_vault()
        clearkey = vault.get_clearkey_hex(slug)
        if clearkey:
            text = raw_data.decode("utf-8", errors="ignore")
            modified_text = vault.inject_clearkey_into_mpd(text, clearkey)
            return modified_text.encode("utf-8"), resolved_url

        return raw_data, resolved_url

    @staticmethod
    def _extract_token(url: str) -> Optional[str]:
        m = _TOKEN_RX.search(url or "")
        return m.group(1) if m else None

    def fetch_clear_manifest(self, slug: str) -> Tuple[bytes, str]:
        """
        Descarga un manifiesto sin cifrado: usa clear_url si está disponible,
        y si falla hace fallback al MPD resuelto del canal base. El resultado
        se sanitiza eliminando ContentProtection y absolutizando BaseURL.
        """
        clean_slug = slug.strip().lower()
        base_slug = clean_slug[6:] if clean_slug.startswith("clear:") else clean_slug

        clear_entry = self._slug_mappings.get(f"clear:{base_slug}")
        clear_url = clear_entry.get("clear_url") if isinstance(clear_entry, dict) else None
        final_url = ""
        raw_bytes: Optional[bytes] = None
        headers = {
            "User-Agent": USER_AGENT,
            "Origin": _ORIGIN_HEADER,
            "Referer": _REFERER_HEADER,
        }

        if clear_url:
            url = str(clear_url)
            if "tok_{token}" in url:
                if base_slug in self._slug_mappings:
                    base_url = self.resolve_stream(base_slug)
                    token = self._extract_token(base_url)
                    if token:
                        url = url.replace("tok_{token}", token)
                    else:
                        url = ""
                else:
                    url = ""
            if url:
                try:
                    resp = self._http_pool.request(
                        "GET",
                        url,
                        headers=headers,
                        timeout=5.0,
                        follow_redirects=True,
                    )
                    if resp.status >= 400:
                        raise RuntimeError(f"HTTP {resp.status}")
                    raw_bytes = resp.body
                    final_url = url
                except (http.client.HTTPException, OSError, TimeoutError, RuntimeError) as exc:
                    log_warn(f"Fallo descargando manifiesto sin cifrado ({safe_host(url)}): {exc}")
                    raw_bytes = None

        if raw_bytes is None:
            base_entry = self._slug_mappings.get(base_slug)
            if not isinstance(base_entry, dict) or not (
                base_entry.get("seed_rel") or base_entry.get("direct_url")
            ):
                raise ValueError(f"Manifiesto clear no encontrado: {slug}")
            final_url = self.resolve_stream(base_slug)
            resp = self._http_pool.request(
                "GET",
                final_url,
                headers=headers,
                timeout=5.0,
                follow_redirects=True,
            )
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status} descargando manifiesto fallback para {slug}")
            raw_bytes = resp.body

        return strip_content_protection(raw_bytes, final_url), final_url
