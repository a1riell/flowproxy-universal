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
import html
import http.client
import json
import logging
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.parse
import xml.etree.ElementTree as ET

try:
    import xbmcaddon  # type: ignore[import-not-found]
except ImportError:
    xbmcaddon = None  # type: ignore[assignment]

from .flow_cdntoken import FlowCdnTokenManager
from .snapshot_sync import decode_snapshot_payload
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
# R9: la caché de canales nunca debe superar 5 min para que una recarga de
# MPD vuelva a pasar por el proxy local y obtenga un JWT fresco a tiempo.
_CHANNEL_CACHE_MAX_TTL_SECONDS = 300.0
_SEED_FORBIDDEN_COOLDOWN_SECONDS = 30.0
_MAX_MPD_BYTES = 4 * 1024 * 1024


def import_flow_credentials_from_source(
    source: str, target_dir: Optional[Path] = None, dat_key: str = ""
) -> Path:
    """Validate and atomically store optional Flow credentials without logging them."""
    data = fetch_external_asset(source, max_bytes=512 * 1024, verify_tls=True)
    effective_key = str(dat_key or "").strip()
    if not effective_key:
        try:
            effective_key = str(get_addon_setting("flow_credentials_key", "") or "").strip()
        except Exception:
            effective_key = ""
    parsed = decode_snapshot_payload(data, dat_key=effective_key) if effective_key else json.loads(data.decode("utf-8"))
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
    for _prefix, _uri in (
        ("cenc", "urn:mpeg:cenc:2013"),
        ("mspr", "urn:microsoft:playready"),
        ("xsi", "http://www.w3.org/2001/XMLSchema-instance"),
        ("xlink", "http://www.w3.org/1999/xlink"),
    ):
        ET.register_namespace(_prefix, _uri)
    for _p, _u in re.findall(rb'xmlns:([A-Za-z0-9_.-]+)=["\']([^"\']+)["\']', mpd_bytes):
        _prefix = _p.decode("ascii", "ignore")
        _uri = _u.decode("utf-8", "ignore")
        if _prefix and _uri:
            ET.register_namespace(_prefix, _uri)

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


def _manifest_base_dir(manifest_url: str) -> str:
    """Directorio absoluto del manifiesto (URL con '/' final)."""
    try:
        return urllib.parse.urljoin(manifest_url, ".")
    except Exception:
        return manifest_url


def rewrite_live_manifest_baseurl(mpd_text, manifest_url: str):
    """Relaya un MPD vivo sin que Kodi vuelva directo al CDN.

    - Elimina ``<Location>`` (evita que la recarga del manifiesto salte al CDN).
    - Conserva ``<ContentProtection>`` intacto (ClearKey/Widevine).
    - Absolutiza los ``<BaseURL>`` existentes o inyecta uno en la raíz con el
      directorio del manifiesto original, de modo que los segmentos relativos
      sigan resolviéndose contra el CDN.

    Acepta ``str`` o ``bytes`` y devuelve el mismo tipo recibido.
    """
    is_text = isinstance(mpd_text, str)
    raw = mpd_text.encode("utf-8") if is_text else bytes(mpd_text or b"")
    base_dir = _manifest_base_dir(manifest_url)

    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        # Fallback tolerante: quitar Location e inyectar BaseURL tras <MPD ...>.
        text = raw.decode("utf-8", errors="ignore")
        text = re.sub(
            r"<(?:\w+:)?Location\b[^>]*>.*?</(?:\w+:)?Location>",
            "",
            text,
            flags=re.IGNORECASE | re.DOTALL,
        )
        text = re.sub(
            r"(<MPD\b[^>]*>)",
            lambda m: m.group(1) + f"<BaseURL>{base_dir}</BaseURL>",
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        return text if is_text else text.encode("utf-8")

    ET.register_namespace("", _DASH_NAMESPACE)
    for _prefix, _uri in (
        ("cenc", "urn:mpeg:cenc:2013"),
        ("mspr", "urn:microsoft:playready"),
        ("xsi", "http://www.w3.org/2001/XMLSchema-instance"),
        ("xlink", "http://www.w3.org/1999/xlink"),
    ):
        ET.register_namespace(_prefix, _uri)
    for _p, _u in re.findall(rb'xmlns:([A-Za-z0-9_.-]+)=["\']([^"\']+)["\']', raw):
        _prefix = _p.decode("ascii", "ignore")
        _uri = _u.decode("utf-8", "ignore")
        if _prefix and _uri:
            ET.register_namespace(_prefix, _uri)

    for parent in root.iter():
        for child in list(parent):
            if child.tag.rsplit("}", 1)[-1] == "Location":
                parent.remove(child)

    base_elements = [
        elem for elem in root.iter()
        if elem.tag.rsplit("}", 1)[-1] == "BaseURL"
    ]
    if base_elements:
        for elem in base_elements:
            text = (elem.text or "").strip()
            elem.text = urllib.parse.urljoin(manifest_url, text) if text else base_dir
    else:
        ns_match = re.match(r"^\{(.+)\}$", root.tag)
        base_tag = f"{{{ns_match.group(1)}}}BaseURL" if ns_match else "BaseURL"
        base_elem = ET.Element(base_tag)
        base_elem.text = base_dir
        root.insert(0, base_elem)

    serialized = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return serialized.decode("utf-8") if is_text else serialized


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

    SAFETY_MARGIN_SECONDS = 300.0
    MAX_TOKEN_LIFETIME_SECONDS = 7 * 24 * 3600
    FALLBACK_TTL_SECONDS = 900.0
    FHD_NEGATIVE_TTL_SECONDS = 900.0
    FHD_POSITIVE_TTL_SECONDS = 1800.0
    FHD_PROBE_MAX_BYTES = 65536
    FHD_INIT_PROBE_MAX_BYTES = 256
    FHD_CACHE_MAX_ENTRIES = FHD_CACHE_MAX_ENTRIES

    DEFAULT_CACHE_TTL_HOURS = 1.0

    def __init__(
        self,
        cache_ttl_seconds: Optional[float] = None,
        prefer_fhd_wl: Optional[bool] = None,
        local_logos_only: Optional[bool] = None,
        cdntoken_provider: Optional[Callable[[str], Optional[str]]] = None,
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
        self._cache_lock = threading.Lock()
        # path -> (es_fhd, deadline_monotonic) con evicción LRU
        self._fhd_cache: OrderedDict[str, Tuple[bool, float]] = OrderedDict()
        self._fhd_lock = threading.Lock()
        self._slug_locks: Dict[str, threading.Lock] = {}
        self._slug_locks_guard = threading.Lock()
        self._seed_backoff_until: float = 0.0
        self._slug_backoff_until: Dict[str, float] = {}

        self._cdntoken_provider = cdntoken_provider
        # El gestor sólo lee credenciales locales al construirse: cero red.
        self._cdntoken_manager = FlowCdnTokenManager()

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

    def reload_credentials(self) -> bool:
        """Invalida caché de canales y recarga credenciales/sesión Flow."""
        with self._cache_lock:
            self._channel_cache.clear()
            self._slug_backoff_until.clear()
        self._seed_backoff_until = 0.0
        return bool(self._cdntoken_manager.reload())

    def get_auth_status(self) -> Dict[str, Any]:
        """Estado público (sin secretos) de la autenticación Flow M11/CDN."""
        return self._cdntoken_manager.get_status()

    def maybe_keepalive_flow(self) -> bool:
        """Ejecuta keepalive periódico de la sesión Flow M11 si corresponde."""
        return bool(self._cdntoken_manager.maybe_keepalive())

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
            parts = urllib.parse.urlsplit(url)
            host = (parts.hostname or "").lower()
            segments = [
                s for s in parts.path.split("/")
                if s and not s.startswith("tok_")
            ]
            path_part = "/".join(segments)
            if host and path_part:
                return f"{host}/{path_part}"
            return path_part or url
        except Exception:
            return url

    @staticmethod
    def _extract_mpd_probe_init_url(mpd_bytes: bytes, manifest_url: str) -> Optional[str]:
        """Extrae la URL del primer segmento ``initialization`` del MPD para validar HTTP 200/206.

        Prioriza un ``AdaptationSet`` de video; si el MPD no declara ``initialization=``
        (p. ej. manifiestos mínimos sintéticos), retorna ``None``.
        """
        if not mpd_bytes:
            return None
        text = mpd_bytes.decode("utf-8", errors="ignore")
        if "initialization=" not in text.lower() and "sourceurl=" not in text.lower():
            return None

        base_url = manifest_url
        m_base = re.search(r"<(?:[A-Za-z0-9_.-]+:)?BaseURL\b[^>]*>([^<]+)</", text, re.IGNORECASE)
        if m_base and m_base.group(1).strip():
            base_url = urllib.parse.urljoin(manifest_url, html.unescape(m_base.group(1).strip()))

        manifest_host = (urllib.parse.urlsplit(manifest_url).hostname or "").lower().rstrip(".")
        base_host = (urllib.parse.urlsplit(base_url).hostname or "").lower().rstrip(".")

        def _resolve_block(block: str) -> Optional[str]:
            m_init = re.search(
                r'\b(?:initialization|sourceURL)\s*=\s*"([^"]+)"',
                block,
                re.IGNORECASE,
            )
            if not m_init:
                return None
            tpl = html.unescape(m_init.group(1).strip())
            if not tpl:
                return None
            if "$RepresentationID$" in tpl or "$Bandwidth$" in tpl:
                m_rep = re.search(r"<(?:[A-Za-z0-9_.-]+:)?Representation\b([^>]*)>", block, re.IGNORECASE)
                if not m_rep:
                    return None
                rep_attrs = m_rep.group(1)
                m_id = re.search(r'\bid\s*=\s*"([^"]+)"', rep_attrs, re.IGNORECASE)
                if "$RepresentationID$" in tpl:
                    if not m_id:
                        return None
                    tpl = tpl.replace("$RepresentationID$", html.unescape(m_id.group(1).strip()))
                if "$Bandwidth$" in tpl:
                    m_bw = re.search(r'\bbandwidth\s*=\s*"([^"]+)"', rep_attrs, re.IGNORECASE)
                    if not m_bw:
                        return None
                    tpl = tpl.replace("$Bandwidth$", html.unescape(m_bw.group(1).strip()))
            if "$" in tpl:
                return None
            joined = urllib.parse.urljoin(base_url, tpl)
            try:
                parsed = urllib.parse.urlsplit(joined)
            except Exception:
                return None
            if parsed.scheme.lower() not in ("http", "https"):
                return None
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                return None
            same_origin = bool(manifest_host) and host == manifest_host and (not base_host or base_host == manifest_host)
            flow_domain = any(
                host == suffix or host.endswith(f".{suffix}")
                for suffix in ("cvattv.com.ar", "flow.com.ar")
            )
            if not (same_origin or flow_domain):
                return None
            return joined

        blocks = list(
            re.finditer(
                r"<(?:[A-Za-z0-9_.-]+:)?AdaptationSet\b([^>]*)>(.*?)</(?:[A-Za-z0-9_.-]+:)?AdaptationSet>",
                text,
                re.IGNORECASE | re.DOTALL,
            )
        )
        # Incluir un último AdaptationSet truncado por el límite de 64 KiB si existiera
        tail_start = blocks[-1].end() if blocks else 0
        m_trunc = re.search(
            r"<(?:[A-Za-z0-9_.-]+:)?AdaptationSet\b([^>]*)>(.*)$",
            text[tail_start:],
            re.IGNORECASE | re.DOTALL,
        )
        candidates = [(m.group(1), m.group(2)) for m in blocks]
        if m_trunc:
            candidates.append((m_trunc.group(1), m_trunc.group(2)))

        fallback_url: Optional[str] = None
        for attrs, body in candidates:
            resolved = _resolve_block(body)
            if not resolved:
                continue
            marker = (attrs + " " + body).lower()
            if any(k in marker for k in ("video", "avc1", "hvc1", "height=")):
                return resolved
            if fallback_url is None:
                fallback_url = resolved
        if fallback_url:
            return fallback_url
        return _resolve_block(text)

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
            probe_headers = {
                "User-Agent": USER_AGENT,
                "Origin": _ORIGIN_HEADER,
                "Referer": _REFERER_HEADER,
                "Range": f"bytes=0-{self.FHD_PROBE_MAX_BYTES - 1}",
            }
            resp = self._http_pool.request(
                "GET",
                fhd_url,
                headers=probe_headers,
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
            if is_fhd:
                init_url = self._extract_mpd_probe_init_url(body, fhd_url)
                if init_url:
                    init_resp = self._http_pool.request(
                        "GET",
                        init_url,
                        headers={
                            "User-Agent": USER_AGENT,
                            "Origin": _ORIGIN_HEADER,
                            "Referer": _REFERER_HEADER,
                            "Range": "bytes=0-63",
                        },
                        timeout=2.5,
                        max_bytes=self.FHD_INIT_PROBE_MAX_BYTES,
                        follow_redirects=False,
                    )
                    if init_resp.status not in (200, 206) or not init_resp.body:
                        logger.info(
                            "Variante FHD _wl rechazada en segmento init (HTTP %s); usando perfil base",
                            init_resp.status,
                        )
                        is_fhd = False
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
            if "SA_Live_dash_enc" in source:
                candidates.append(source.replace("SA_Live_dash_enc", "SA_Live_dash_cenc"))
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

        with self._cache_lock:
            cached = self._channel_cache.get(clean_slug)
            if cached is not None:
                url, deadline = cached
                if time.monotonic() < deadline:
                    return url
                self._channel_cache.pop(clean_slug, None)

        with self._slug_lock(clean_slug):
            with self._cache_lock:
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
        now_mono = time.monotonic()
        with self._cache_lock:
            slug_until = self._slug_backoff_until.get(slug, 0.0)
            if slug_until and now_mono >= slug_until:
                self._slug_backoff_until.pop(slug, None)
                slug_until = 0.0
        if now_mono < self._seed_backoff_until or now_mono < slug_until:
            raise RuntimeError("Cooldown activo tras HTTP 403/429 de Flow CDN")
        playback_rel = rel_path.lstrip("/")
        playback_rel = re.sub(
            r"SA_Live_dash_enc_(?!wl(?:/|$))[^/]+",
            "SA_Live_dash_enc",
            playback_rel,
        )
        use_cdntoken = (
            self._cdntoken_provider is not None
            or isinstance(self._http_pool, HttpKeepAlivePool)
        )
        if use_cdntoken:
            playback_rel = re.sub(
                r"SA_Live_dash_cenc(?:_[^/]+)?",
                "SA_Live_dash_enc",
                playback_rel,
            )
            seed_rel = re.sub(
                r"SA_Live_dash_(?:cenc|enc)(?:_[^/]+)?",
                "SA_Live_dash_enc",
                playback_rel,
            )
        else:
            seed_rel = re.sub(
                r"SA_Live_dash_enc(?:_[^/]+)?",
                "SA_Live_dash_cenc",
                playback_rel,
            )
        base_seed_url = f"https://cdn.cvattv.com.ar/{seed_rel}"
        if use_cdntoken:
            if self._cdntoken_provider is not None:
                try:
                    cdntok = self._cdntoken_provider(base_seed_url)
                except Exception:
                    cdntok = None
            else:
                cdntok = self._cdntoken_manager.get_cdn_token(
                    base_seed_url, timeout=6.0
                )
            seed_url = (
                f"{base_seed_url}?cdntoken={cdntok}" if cdntok else base_seed_url
            )
        else:
            seed_url = base_seed_url
        req_headers = {
            "User-Agent": USER_AGENT,
            "Origin": _ORIGIN_HEADER,
            "Referer": _REFERER_HEADER,
        }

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
                    ttl = min(float(ttl), _CHANNEL_CACHE_MAX_TTL_SECONDS)
                    with self._cache_lock:
                        self._channel_cache[slug] = (playback_url, time.monotonic() + ttl)
                    return playback_url

            if resp.status == 429:
                self._seed_backoff_until = time.monotonic() + _SEED_FORBIDDEN_COOLDOWN_SECONDS
            elif resp.status == 403:
                with self._cache_lock:
                    self._slug_backoff_until[slug] = time.monotonic() + _SEED_FORBIDDEN_COOLDOWN_SECONDS
            logger.warning("Seed %s devolvió HTTP %s", safe_host(seed_url), resp.status)
            break

        raise RuntimeError(f"No se pudo resolver redirección Flow para canal {slug}")

    def fetch_manifest_with_clearkey(self, slug: str) -> Tuple[bytes, str]:
        """Resuelve el stream, descarga el manifiesto MPD e inyecta la clave ClearKey correspondiente."""
        resolved_url = self.resolve_stream(slug)
        resp = self._http_pool.request(
            "GET",
            resolved_url,
            headers={
                "User-Agent": USER_AGENT,
                "Origin": _ORIGIN_HEADER,
                "Referer": _REFERER_HEADER,
            },
            timeout=5.0,
            max_bytes=_MAX_MPD_BYTES,
            follow_redirects=True,
        )
        if resp.status == 403 and "/SA_Live_dash_enc_wl/" in resolved_url:
            path_key = self._fhd_cache_key(resolved_url)
            with self._fhd_lock:
                self._fhd_cache[path_key] = (False, time.monotonic() + self.FHD_NEGATIVE_TTL_SECONDS)
            fallback_url = resolved_url.replace("/SA_Live_dash_enc_wl/", "/SA_Live_dash_enc/")
            with self._cache_lock:
                self._channel_cache.pop(slug.strip().lower(), None)
            resolved_url = fallback_url
            resp = self._http_pool.request(
                "GET",
                resolved_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Origin": _ORIGIN_HEADER,
                    "Referer": _REFERER_HEADER,
                },
                timeout=5.0,
                max_bytes=_MAX_MPD_BYTES,
                follow_redirects=True,
            )
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status} descargando MPD para {slug}")
        raw_data = resp.body

        vault = get_default_vault()
        seed_rel = self.get_seed_rel(slug) or ""
        entry = self._slug_mappings.get(slug.strip().lower()) or {}
        canonical = str(entry.get("canonical_name") or "") if isinstance(entry, dict) else ""
        key_id = str(entry.get("key_id") or "") if isinstance(entry, dict) else ""
        if hasattr(vault, "get_clearkey_hex_for_channel"):
            clearkey = vault.get_clearkey_hex_for_channel(
                slug, seed_rel=seed_rel, canonical_name=canonical, key_id=key_id
            )
        else:
            clearkey = vault.get_clearkey_hex(slug)
        if clearkey:
            text = raw_data.decode("utf-8", errors="ignore")
            modified_text = vault.inject_clearkey_into_mpd(text, clearkey)
            return modified_text.encode("utf-8"), resolved_url

        return raw_data, resolved_url

    def fetch_live_manifest(self, slug: str) -> Tuple[bytes, str, str]:
        """Descarga el MPD vivo para relay local (200) con un único re-resolve.

        Si el CDN responde 401/403/410 se invalida la caché del canal, se
        re-resuelve una sola vez y se reintenta. Devuelve
        ``(mpd_bytes, content_type, final_url)``.
        """
        clean_slug = slug.strip().lower()
        headers = {
            "User-Agent": USER_AGENT,
            "Origin": _ORIGIN_HEADER,
            "Referer": _REFERER_HEADER,
        }
        last_error: Optional[BaseException] = None

        for attempt in range(2):
            if attempt:
                with self._cache_lock:
                    self._channel_cache.pop(clean_slug, None)
            try:
                resolved_url = self.resolve_stream(clean_slug)
            except ValueError:
                raise
            except Exception as exc:
                last_error = exc
                if attempt == 0:
                    continue
                raise RuntimeError(f"No se pudo resolver MPD vivo para {clean_slug}") from exc

            try:
                resp = self._http_pool.request(
                    "GET",
                    resolved_url,
                    headers=headers,
                    timeout=5.0,
                    max_bytes=_MAX_MPD_BYTES,
                    follow_redirects=True,
                )
            except (http.client.HTTPException, TimeoutError, OSError) as exc:
                last_error = exc
                if attempt == 0:
                    continue
                raise RuntimeError(f"Error de red descargando MPD para {clean_slug}") from exc

            if resp.status in (401, 403, 410):
                with self._cache_lock:
                    self._channel_cache.pop(clean_slug, None)
                last_error = RuntimeError(
                    f"HTTP {resp.status} descargando MPD para {clean_slug}"
                )
                if attempt == 0:
                    continue
                raise last_error

            if resp.status >= 400:
                raise RuntimeError(
                    f"HTTP {resp.status} descargando MPD para {clean_slug}"
                )

            content_type = "application/dash+xml"
            if resp.headers:
                raw_ct = resp.headers.get("Content-Type")
                if raw_ct:
                    content_type = str(raw_ct)
            final_url = str(getattr(resp, "final_url", "") or resolved_url)
            return resp.body or b"", content_type, final_url

        raise RuntimeError(
            f"No se pudo descargar MPD vivo para {clean_slug}: {last_error}"
        )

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
                        max_bytes=_MAX_MPD_BYTES,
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
                max_bytes=_MAX_MPD_BYTES,
                follow_redirects=True,
            )
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status} descargando manifiesto fallback para {slug}")
            raw_bytes = resp.body

        return strip_content_protection(raw_bytes, final_url), final_url
