"""Clean-room opt-in DGO backup resolver for FlowProxy Universal v2.1.0.

Pure Python 3.8+ stdlib; zero hardcoded credentials, keys, tokens, or Gist IDs.
Supports ClearKey-first playback via local W3C endpoint, optional Widevine CPIX
pass-through, autonomous ``device_owner`` OAuth refresh (local 0600 creds only),
and ``snapshot_reader`` ETag sync.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from contextlib import contextmanager
import datetime as dt
import email.utils
import hashlib
import json
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import urllib.parse
import xml.etree.ElementTree as ET

from .device_profile import get_device_profile
from .fs_utils import atomic_write_bytes
from .snapshot_sync import (
    DGO_FORBIDDEN_SNAPSHOT_KEYS,
    sync_dgo_keys_vault,
    sync_dgo_session_snapshot,
)
from .utils import (
    HttpKeepAlivePool,
    create_verified_ssl_context,
    get_addon_profile_dir,
    get_addon_setting,
    log_info,
    log_warn,
    normalize_iso_timestamp,
)

DGO_GROUP_TITLE = "[20] DGO BACKUP"
DGO_PUBLIC_SESSION_FILENAME = "dgo_session.json"
DGO_DEVICE_CREDS_FILENAME = "dgo_device_credentials.json"
DGO_KEYS_VAULT_FILENAME = "dgo_keys_vault.json"
DGO_CIRCUIT_FILENAME = "dgo_circuit.json"
SCLPC_COOLDOWN_SECONDS = 60.0

AUTHORIZER_ENDPOINT = "https://api.directvgo.com/entitlement/v3/playback/token/authorizer"
CPIX_LICENSE_ENDPOINT = "https://cpix.tbxdrm.com/v1/license/dtvgo/widevine"
TBX_TOKEN_ENDPOINT = "https://dtv-oidc.tbxapis.com/v2/oauth2/token"
MSO_TOKEN_ENDPOINT = "https://sm-dgo.vrioservices.com/v3/oauth2/token"

DGO_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36"
)
DGO_STREAM_HEADERS = (
    f"User-Agent={urllib.parse.quote(DGO_USER_AGENT, safe='/')}"
    f"&Origin={urllib.parse.quote('https://www.directvgo.com', safe='/')}"
    f"&Referer={urllib.parse.quote('https://www.directvgo.com/', safe='/')}"
)

DASH_NAMESPACE = "urn:mpeg:dash:schema:mpd:2011"
CENC_NAMESPACE = "urn:mpeg:cenc:2013"
ET.register_namespace("", DASH_NAMESPACE)
ET.register_namespace("cenc", CENC_NAMESPACE)
WIDEVINE_SYSTEM_ID = "edef8ba979d64acea3c827dcd51d21ed"
CLEARKEY_SCHEME_ID = "urn:uuid:1077efec-c0b2-4d02-ace3-3c1e52e2fb4b"
_DRM_MARKERS = (
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed",
    "9a04f079-9840-4286-ab92-e65be0885f95",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2",
)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_ISO_DUR_RE = re.compile(
    r"^P(?:(?P<d>\d+(?:\.\d+)?)D)?(?:T(?:(?P<h>\d+(?:\.\d+)?)H)?"
    r"(?:(?P<m>\d+(?:\.\d+)?)M)?(?:(?P<s>\d+(?:\.\d+)?)S)?)?$"
)
_PSSH_RE = re.compile(
    r"<(?:[A-Za-z0-9_.-]+:)?pssh\b[^>]*>(.*?)</(?:[A-Za-z0-9_.-]+:)?pssh>",
    flags=re.IGNORECASE | re.DOTALL,
)
_KID_ATTR_RE = re.compile(r'(?:cenc:)?default_KID="([^"]+)"', flags=re.IGNORECASE)
_MEDIA_EXTS = (".mp4", ".m4s", ".cmfv", ".cmfa", ".vtt", ".webvtt", ".ttml", ".xml")


class DgoChannelUnavailableError(RuntimeError):
    """Fail-closed error when channel or ClearKey material is unavailable."""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _session_identity_fingerprint(doc: Any) -> str:
    """Devuelve huella SHA-256 de (id_token, device_id) o vacío si no hay id_token."""
    if not isinstance(doc, dict):
        return ""
    id_token = str(doc.get("id_token") or "").strip()
    if not id_token:
        return ""
    device_id = str(doc.get("device_id") or "").strip()
    return hashlib.sha256(f"{id_token}|{device_id}".encode("utf-8")).hexdigest()


def extract_jwt_claims(token: str) -> Dict[str, Any]:
    """Decode JWT payload claims without verifying signature; returns ``{}`` on error."""
    parts = str(token or "").strip().split(".")
    if len(parts) < 2 or not parts[1]:
        return {}
    try:
        raw = base64.urlsafe_b64decode((parts[1] + "=" * (-len(parts[1]) % 4)).encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _read_varint(buf: bytes, off: int) -> Tuple[int, int]:
    val = shift = 0
    while off < len(buf):
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7
        if shift > 63:
            break
    raise ValueError("varint truncado")


def _kids_from_pssh(box: bytes) -> List[str]:
    if len(box) < 32 or box[4:8] != b"pssh":
        return []
    ver, sys_id, off = box[8], box[12:28].hex().lower(), 28
    kids: List[str] = []
    if ver > 0:
        if off + 4 > len(box):
            return []
        cnt = int.from_bytes(box[off:off + 4], "big")
        off += 4
        for _ in range(cnt):
            if off + 16 > len(box):
                return kids
            kids.append(box[off:off + 16].hex().lower())
            off += 16
    if off + 4 > len(box):
        return kids
    size = int.from_bytes(box[off:off + 4], "big")
    payload = box[off + 4:off + 4 + size]
    if sys_id != WIDEVINE_SYSTEM_ID:
        return kids
    idx = 0
    while idx < len(payload):
        try:
            tag, idx = _read_varint(payload, idx)
            field, wire = tag >> 3, tag & 0x7
            if wire == 0:
                _, idx = _read_varint(payload, idx)
            elif wire == 2:
                ln, idx = _read_varint(payload, idx)
                val, idx = payload[idx:idx + ln], idx + ln
                if field == 2 and len(val) == 16:
                    kids.append(val.hex().lower())
            elif wire in (1, 5):
                idx += 8 if wire == 1 else 4
            else:
                break
        except ValueError:
            break
    return kids


def extract_kids_from_mpd(mpd_bytes: bytes) -> List[str]:
    """Return unique 32-hex lowercase KIDs from ``cenc:default_KID`` and PSSH boxes."""
    text = mpd_bytes.decode("utf-8", errors="replace") if isinstance(mpd_bytes, (bytes, bytearray)) else str(mpd_bytes or "")
    seen: Set[str] = set()
    out: List[str] = []
    for cand in _KID_ATTR_RE.findall(text):
        c = cand.replace("-", "").strip().lower()
        if _HEX32_RE.match(c) and c not in seen:
            seen.add(c)
            out.append(c)
    for raw_b64 in _PSSH_RE.findall(text):
        try:
            box = base64.b64decode("".join(raw_b64.split()), validate=False)
        except Exception:
            continue
        for c in _kids_from_pssh(box):
            if _HEX32_RE.match(c) and c not in seen:
                seen.add(c)
                out.append(c)
    return out


def _merge_url_query(url: str, extra_query: str) -> str:
    if not extra_query:
        return url
    p = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    remote = urllib.parse.parse_qsl(extra_query, keep_blank_values=True)
    r_names = {k for k, _ in remote}
    existing = [(k, v) for k, v in existing if k not in {"hdnts", "hdntl", "da", "tokenization"} or k not in r_names]
    e_names = {k for k, _ in existing}
    merged = urllib.parse.urlencode(existing + [(k, v) for k, v in remote if k not in e_names], safe="$")
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, merged, p.fragment))


def _parse_dur(val: Optional[str]) -> Optional[float]:
    m = _ISO_DUR_RE.match(val.strip()) if val else None
    if not m:
        return None
    g = {k: float(v or 0.0) for k, v in m.groupdict().items()}
    return g["d"] * 86400.0 + g["h"] * 3600.0 + g["m"] * 60.0 + g["s"]


def _parse_dt(val: Optional[str]) -> Optional[dt.datetime]:
    if not val:
        return None
    try:
        parsed = dt.datetime.fromisoformat(normalize_iso_timestamp(val))
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _prune_to_live_period(root: ET.Element, live_delay: float = 12.0, safety_window: float = 45.0) -> int:
    if root.attrib.get("type", "").lower() != "dynamic":
        return 0
    periods = [c for c in list(root) if _local(c.tag) == "Period"]
    if len(periods) <= 1:
        return 0
    ast = _parse_dt(root.attrib.get("availabilityStartTime"))
    utc_now = next(
        (_parse_dt(e.attrib.get("value")) for e in root if _local(e.tag) == "UTCTiming" and "direct" in e.attrib.get("schemeIdUri", "").lower() and _parse_dt(e.attrib.get("value"))),
        None,
    ) or _parse_dt(root.attrib.get("publishTime"))
    if ast is None or utc_now is None:
        return 0
    target = max(0.0, (utc_now - ast).total_seconds() - live_delay)
    win_start = max(0.0, target - safety_window)
    starts: List[float] = []
    prev_end: Optional[float] = 0.0
    for idx, per in enumerate(periods):
        exp_s = _parse_dur(per.attrib.get("start"))
        start = exp_s if exp_s is not None else (0.0 if idx == 0 else prev_end)
        if start is None:
            return 0
        starts.append(start)
        dur = _parse_dur(per.attrib.get("duration"))
        prev_end = start + dur if dur is not None else None
    active_idx = None
    for idx, st in enumerate(starts):
        dur = _parse_dur(periods[idx].attrib.get("duration"))
        end = st + dur if dur is not None else (starts[idx + 1] if idx + 1 < len(starts) else None)
        if st <= target and (end is None or target < end):
            active_idx = idx
    if active_idx is None:
        return 0
    keep = set()
    for idx, per in enumerate(periods):
        if idx >= active_idx:
            keep.add(per)
        else:
            dur = _parse_dur(per.attrib.get("duration"))
            end = starts[idx] + dur if dur is not None else (starts[idx + 1] if idx + 1 < len(starts) else None)
            if end is None or end > win_start:
                keep.add(per)
    if len(keep) == len(periods):
        return 0
    for idx, per in enumerate(periods):
        if per in keep and "start" not in per.attrib:
            per.attrib["start"] = f"PT{starts[idx]:.3f}S"
    removed = 0
    for per in periods:
        if per not in keep:
            root.remove(per)
            removed += 1
    return removed


def _set_dash_da(url: str, val: str) -> str:
    p = urllib.parse.urlsplit(url)
    if not p.query:
        return url
    found = False
    out = []
    for pair in p.query.split("&"):
        name, sep, _ = pair.partition("=")
        if urllib.parse.unquote_plus(name) == "da":
            found = True
            out.append(f"{name}{sep}{val}" if sep else f"{name}={val}")
        else:
            out.append(pair)
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "&".join(out), p.fragment)) if found else url


def _signed_url_ttl(url: str, default_ttl: float, margin: float, now_epoch: float) -> float:
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    tok = (q.get("hdnts") or q.get("hdntl") or [""])[0]
    m = re.search(r"(?:^|[~&])exp=(\d+)(?:[~&]|$)", tok)
    return max(0.0, min(default_ttl, float(m.group(1)) - now_epoch - margin)) if m else default_ttl


def _manifest_cache_ttl_from_root(root: ET.Element) -> float:
    if root.attrib.get("type", "").lower() != "dynamic":
        return 30.0
    upd = _parse_dur(root.attrib.get("minimumUpdatePeriod"))
    return 1.0 if upd is None else (0.0 if upd <= 0 else max(0.10, min(1.0, upd * 0.5)))


def _manifest_cache_ttl(mpd: bytes) -> float:
    try:
        root = ET.fromstring(mpd)
    except (ET.ParseError, TypeError, ValueError):
        return 1.0
    return _manifest_cache_ttl_from_root(root)


def _inspect_live_root_drm(root: ET.Element) -> Tuple[List[str], bool]:
    """Extract live KIDs and DRM presence directly from a pruned MPD ElementTree."""
    seen: Set[str] = set()
    attr_kids: List[str] = []
    pssh_kids: List[str] = []
    has_drm = False
    for elem in root.iter():
        tag_local = _local(elem.tag)
        if tag_local == "ContentProtection":
            if not has_drm:
                sch = (elem.attrib.get("schemeIdUri") or "").lower()
                if "mp4protection:2011" in sch or any(m in sch for m in _DRM_MARKERS):
                    has_drm = True
        for attr_name, attr_val in elem.attrib.items():
            if _local(attr_name).lower() == "default_kid":
                c = str(attr_val or "").replace("-", "").strip().lower()
                if _HEX32_RE.match(c) and c not in seen:
                    seen.add(c)
                    attr_kids.append(c)
        if tag_local.lower() == "pssh" and elem.text:
            try:
                box = base64.b64decode("".join(elem.text.split()), validate=False)
            except Exception:
                continue
            for c in _kids_from_pssh(box):
                if _HEX32_RE.match(c) and c not in seen:
                    seen.add(c)
                    pssh_kids.append(c)
    return attr_kids + pssh_kids, has_drm


def _inspect_live_mpd_drm(raw_mpd: bytes) -> Tuple[List[str], bool]:
    """Prune historical Periods first, then extract live KIDs and DRM presence."""
    data = raw_mpd.encode("utf-8") if isinstance(raw_mpd, str) else bytes(raw_mpd or b"")
    try:
        root = ET.fromstring(data)
        _prune_to_live_period(root)
        return _inspect_live_root_drm(root)
    except ET.ParseError:
        text = data.decode("utf-8", errors="replace").lower()
        has_drm = "mp4protection:2011" in text or any(m in text for m in _DRM_MARKERS)
        return extract_kids_from_mpd(data), has_drm


def _rewrite_dgo_mpd_root(
    root: ET.Element,
    manifest_url: str,
    *,
    clearkey_default_kid: str = "",
    already_pruned: bool = False,
) -> bytes:
    """Rewrite an already-parsed DGO MPD ElementTree for ISA in a single pass."""
    p = urllib.parse.urlsplit(manifest_url)
    query = p.query.strip()
    fallback_base = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path.rsplit("/", 1)[0] + "/", "", ""))

    if not already_pruned:
        _prune_to_live_period(root)
    if root.attrib.get("type", "").lower() == "dynamic":
        root.set("suggestedPresentationDelay", "PT12S")
        min_buf = _parse_dur(root.attrib.get("minBufferTime"))
        if min_buf is None or min_buf < 4.0:
            root.set("minBufferTime", "PT4S")

    for child in list(root):
        if _local(child.tag) == "Location":
            root.remove(child)

    root_bases = [e for e in list(root) if _local(e.tag) == "BaseURL"]
    if not root_bases:
        b = ET.Element(f"{{{DASH_NAMESPACE}}}BaseURL")
        b.text = fallback_base
        pos = next((i for i, c in enumerate(list(root)) if _local(c.tag) in ("Location", "Period", "Metrics")), len(root))
        root.insert(pos, b)
    else:
        for b in root_bases:
            if b.text and b.text.strip():
                b.text = urllib.parse.urljoin(fallback_base, b.text.strip())

    parents = {c: par for par in root.iter() for c in list(par)}
    for e in root.iter():
        tag = _local(e.tag)
        if tag == "BaseURL" and e.text:
            txt = e.text.strip()
            par = parents.get(e)
            ptags = {_local(c.tag) for c in list(par)} if par is not None else set()
            if "SegmentBase" in ptags or urllib.parse.urlsplit(txt).path.lower().endswith(_MEDIA_EXTS):
                e.text = _merge_url_query(txt, query)
        elif tag in ("SegmentTemplate", "SegmentURL"):
            for attr in ("initialization", "media"):
                if e.attrib.get(attr):
                    e.attrib[attr] = _merge_url_query(e.attrib[attr], query)
        elif tag in ("Initialization", "RepresentationIndex") and e.attrib.get("sourceURL"):
            e.attrib["sourceURL"] = _merge_url_query(e.attrib["sourceURL"], query)

    kid_clean = str(clearkey_default_kid or "").replace("-", "").strip().lower()
    if _HEX32_RE.match(kid_clean):
        removed = 0
        had_drm_as: Set[ET.Element] = set()
        for par in list(root.iter()):
            for ch in list(par):
                if _local(ch.tag) != "ContentProtection":
                    continue
                sch = (ch.attrib.get("schemeIdUri") or "").lower()
                if any(m in sch for m in _DRM_MARKERS):
                    anc = par
                    while anc is not None and _local(anc.tag) != "AdaptationSet":
                        anc = parents.get(anc)
                    if anc is not None:
                        had_drm_as.add(anc)
                    par.remove(ch)
                    removed += 1
        for e in root.iter():
            if _local(e.tag) == "ContentProtection" and "mp4protection:2011" in (e.attrib.get("schemeIdUri") or "").lower():
                if not (e.attrib.get(f"{{{CENC_NAMESPACE}}}default_KID") or e.attrib.get("default_KID")):
                    e.set(f"{{{CENC_NAMESPACE}}}default_KID", kid_clean)
        for elem in root.iter():
            if _local(elem.tag) != "AdaptationSet":
                continue
            cps = [c for c in elem if _local(c.tag) == "ContentProtection"] + [
                rc for r in elem if _local(r.tag) == "Representation" for rc in r if _local(rc.tag) == "ContentProtection"
            ]
            schemes = [(c.attrib.get("schemeIdUri") or "").lower() for c in cps]
            has_ck = any(CLEARKEY_SCHEME_ID in s for s in schemes)
            is_prot = (elem in had_drm_as) or any("mp4protection:2011" in s or "cenc" in s for s in schemes) or (removed > 0 and not had_drm_as)
            if is_prot and not has_ck:
                as_kid = ""
                for c in cps:
                    cand_kid = (
                        c.attrib.get(f"{{{CENC_NAMESPACE}}}default_KID")
                        or c.attrib.get("default_KID")
                        or ""
                    ).replace("-", "").strip().lower()
                    if _HEX32_RE.match(cand_kid):
                        as_kid = cand_kid
                        break
                ck = ET.Element(f"{{{DASH_NAMESPACE}}}ContentProtection")
                ck.set("schemeIdUri", CLEARKEY_SCHEME_ID)
                ck.set("value", "ClearKey")
                ck.set(f"{{{CENC_NAMESPACE}}}default_KID", as_kid or kid_clean)
                elem.insert(0, ck)
        for ch in list(root):
            if _local(ch.tag) == "ContentProtection":
                root.remove(ch)

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def rewrite_dgo_mpd(mpd_bytes: bytes, manifest_url: str, *, clearkey_default_kid: str = "") -> bytes:
    """Rewrite a DGO MediaTailor/DASH MPD for ISA, optionally converting DRM to ClearKey."""
    raw = mpd_bytes.encode("utf-8") if isinstance(mpd_bytes, str) else bytes(mpd_bytes)
    root = ET.fromstring(raw)
    return _rewrite_dgo_mpd_root(root, manifest_url, clearkey_default_kid=clearkey_default_kid)


def _hex_to_b64url(hex_str: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(hex_str)).decode("ascii").rstrip("=")


def build_clearkey_w3c_response(request_body: bytes, key_lookup: Dict[str, str]) -> Tuple[int, bytes]:
    """Build W3C ClearKey JSON license response (400 invalid, 503 missing KID, 200 ok)."""
    try:
        parsed = json.loads(bytes(request_body or b"").decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return 400, b'{"error":"invalid_clearkey_request"}'
    req_kids = parsed.get("kids") if isinstance(parsed, dict) else None
    if not isinstance(req_kids, list) or not req_kids:
        return 400, b'{"error":"invalid_clearkey_request"}'

    norm = {
        str(k or "").replace("-", "").strip().lower(): str(v or "").replace("-", "").strip().lower()
        for k, v in (key_lookup or {}).items()
    }
    norm = {k: v for k, v in norm.items() if _HEX32_RE.match(k) and _HEX32_RE.match(v)}

    out: List[Dict[str, str]] = []
    for item in req_kids:
        if not isinstance(item, str) or not item.strip():
            return 400, b'{"error":"invalid_clearkey_request"}'
        tok = item.strip()
        try:
            raw_kid = base64.urlsafe_b64decode((tok + "=" * (-len(tok) % 4)).encode("ascii"))
        except Exception:
            return 400, b'{"error":"invalid_clearkey_request"}'
        if len(raw_kid) != 16:
            return 400, b'{"error":"invalid_clearkey_request"}'
        kid_hex = raw_kid.hex().lower()
        key_hex = norm.get(kid_hex)
        if not key_hex:
            return 503, b'{"error":"clearkey_not_available"}'
        out.append({"kty": "oct", "kid": _hex_to_b64url(kid_hex), "k": _hex_to_b64url(key_hex)})
    return 200, json.dumps({"keys": out, "type": "temporary"}, separators=(",", ":")).encode("utf-8")


class DgoResolver:
    """Opt-in DGO backup resolver (``device_owner`` autonomous or ``snapshot_reader``)."""

    DEFAULT_TTL = 1800.0
    SAFETY_MARGIN = 60.0

    def __init__(
        self,
        profile_dir: Optional[Path] = None,
        channels_path: Optional[Path] = None,
        http_pool: Optional[Any] = None,
    ) -> None:
        self.profile_dir = Path(profile_dir) if profile_dir is not None else get_addon_profile_dir()
        self.channels_path = (
            Path(channels_path) if channels_path is not None else (Path(__file__).resolve().parent / "dgo_channels.json")
        )
        is_light = str(getattr(get_device_profile(), "tier", "") or "").lower() == "light"
        self._manifest_cache_max = 4 if is_light else 8
        self._max_response_bytes = (2 if is_light else 4) * 1024 * 1024
        self._owns_pool = http_pool is None
        self._http_pool = http_pool if http_pool is not None else HttpKeepAlivePool(
            ssl_context=create_verified_ssl_context(), max_hosts=4, max_per_host=2, idle_ttl=30.0, default_max_redirects=3
        )
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._circuit_lock = threading.RLock()
        self._stream_inflight_guard = threading.Lock()
        self._stream_inflight_locks: Dict[str, list] = {}
        self._manifest_inflight_guard = threading.Lock()
        self._manifest_inflight_locks: Dict[str, list] = {}
        self._channels: Dict[str, Dict[str, Any]] = {}
        self._stream_cache: Dict[str, Tuple[str, float]] = {}
        self._manifest_cache: OrderedDict[str, Tuple[str, bytes, float]] = OrderedDict()
        self._drm_token_cache: Dict[str, Tuple[str, float]] = {}
        self._slug_backoff_until: Dict[str, float] = {}
        self._vault_sig: Optional[Tuple[int, int]] = None
        self._vault_keys: Dict[str, str] = {}
        self._vault_slugs: Set[str] = set()
        self._server_offset: float = 0.0
        self._load_channels()

    def _p(self, name: str) -> Path:
        return self.profile_dir / name

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            if not path.is_file():
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError, TypeError):
            return None

    def _load_channels(self) -> None:
        raw = self._read_json(self.channels_path) or {}
        self._channels = {
            str(s).strip().lower(): dict(m)
            for s, m in raw.items()
            if isinstance(m, dict) and m.get("enabled") is not False and m.get("channel_id")
        }

    def _now(self) -> float:
        return time.time() + self._server_offset

    def _update_clock(self, headers: Any) -> None:
        date_hdr = (headers.get("Date") or headers.get("date")) if headers is not None else None
        if not date_hdr:
            return
        try:
            parsed = email.utils.parsedate_to_datetime(str(date_hdr))
            if parsed is not None:
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=dt.timezone.utc)
                off = parsed.timestamp() - time.time()
                self._server_offset = off if abs(off) > 30.0 else 0.0
        except (TypeError, ValueError, OverflowError):
            pass

    @staticmethod
    def _session_exp(doc: Dict[str, Any]) -> float:
        claims = extract_jwt_claims(str(doc.get("id_token") or ""))
        try:
            return float(claims.get("exp") or doc.get("expires_at") or doc.get("exp") or 0.0)
        except (TypeError, ValueError):
            return 0.0

    def get_role(self) -> str:
        creds = self._read_json(self._p(DGO_DEVICE_CREDS_FILENAME))
        if creds and str(creds.get("refresh_token") or "").strip() and str(creds.get("device_id") or "").strip():
            return "device_owner"
        return "snapshot_reader"

    def _load_session(self) -> Optional[Dict[str, Any]]:
        if self.get_role() == "device_owner":
            return self._read_json(self._p(DGO_DEVICE_CREDS_FILENAME))
        doc = self._read_json(self._p(DGO_PUBLIC_SESSION_FILENAME))
        if doc is None:
            return None
        if any(str(k).lower() in DGO_FORBIDDEN_SNAPSHOT_KEYS for k in doc):
            log_warn("dgo_session.json rechazado en snapshot_reader por clave privada")
            return None
        return doc

    @staticmethod
    @contextmanager
    def _slug_inflight_lock(guard: threading.Lock, table: Dict[str, list], key: str):
        """Lock single-flight por slug con refcount para evitar fugas de memoria."""
        with guard:
            entry = table.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                table[key] = entry
            entry[1] += 1
        lock = entry[0]
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
            with guard:
                entry[1] -= 1
                if entry[1] <= 0:
                    table.pop(key, None)

    def _read_circuit(self) -> Dict[str, Any]:
        with self._circuit_lock:
            return self._read_json(self._p(DGO_CIRCUIT_FILENAME)) or {}

    def _write_circuit(self, doc: Dict[str, Any]) -> None:
        with self._circuit_lock:
            try:
                self.profile_dir.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(self._p(DGO_CIRCUIT_FILENAME), json.dumps(doc, separators=(",", ":")).encode("utf-8"), mode=0o600)
            except OSError:
                pass

    def _clear_circuit(self) -> None:
        with self._circuit_lock:
            try:
                p = self._p(DGO_CIRCUIT_FILENAME)
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def _circuit_state(self) -> Tuple[bool, bool]:
        with self._circuit_lock:
            doc = self._read_circuit()
            if bool(doc.get("reauth_required")):
                return True, True
            until = max(float(doc.get("retry_after") or 0.0), float(doc.get("transient_until") or 0.0))
            now = time.time()
            if (until - now) > 3600.0:
                self._clear_circuit()
                return False, False
            return until > now, False

    def _trip_reauth(self, reason: str) -> None:
        with self._circuit_lock:
            self._write_circuit({"reauth_required": True, "reason": str(reason), "tripped_at": time.time()})

    def _trip_transient(self, reason: str, retry_after_hdr: Optional[str] = None) -> None:
        with self._circuit_lock:
            count = int(self._read_circuit().get("consecutive_errors") or 0) + 1
            delay = min(3600.0, 60.0 * (2 ** min(count - 1, 6)))
            if retry_after_hdr and str(retry_after_hdr).strip().isdigit():
                delay = min(3600.0, max(delay, float(int(str(retry_after_hdr).strip()))))
            self._write_circuit({
                "reauth_required": False, "reason": str(reason), "consecutive_errors": count,
                "retry_after": time.time() + delay, "tripped_at": time.time(),
            })

    def get_channels(self) -> Dict[str, Dict[str, Any]]:
        return {slug: dict(meta) for slug, meta in self._channels.items()}

    def _load_vault(self) -> Tuple[Dict[str, str], Set[str]]:
        path = self._p(DGO_KEYS_VAULT_FILENAME)
        try:
            st = path.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            with self._lock:
                self._vault_sig, self._vault_keys, self._vault_slugs = None, {}, set()
            return {}, set()
        with self._lock:
            if self._vault_sig == sig:
                return dict(self._vault_keys), set(self._vault_slugs)
        doc = self._read_json(path) or {}
        raw_keys = doc.get("keys") if isinstance(doc.get("keys"), dict) else {}
        keys_map: Dict[str, str] = {}
        slugs: Set[str] = set()
        for kid, entry in raw_keys.items():
            kc = str(kid or "").replace("-", "").strip().lower()
            val = str(entry.get("key") if isinstance(entry, dict) else (entry if isinstance(entry, str) else "") or "").replace("-", "").strip().lower()
            if _HEX32_RE.match(kc) and _HEX32_RE.match(val):
                keys_map[kc] = val
                if isinstance(entry, dict):
                    for fld in ("slug", "channel_id", "drm_id"):
                        fv = str(entry.get(fld) or "").strip().lower()
                        if fv:
                            slugs.add(fv)
        with self._lock:
            self._vault_sig, self._vault_keys, self._vault_slugs = sig, keys_map, slugs
        return dict(keys_map), set(slugs)

    def get_clearkey_map(self) -> Dict[str, str]:
        return self._load_vault()[0]

    def get_clearkey_slugs(self) -> Set[str]:
        """Devuelve una copia del conjunto de identificadores con ClearKey disponible."""
        keys_map, slugs = self._load_vault()
        return slugs if keys_map else set()

    def make_clearkey_checker(self) -> Callable[[str], bool]:
        """Predicado O(1) reutilizable durante toda la construcción de M3U / /api/channels."""
        slugs = self.get_clearkey_slugs()
        if not slugs:
            return lambda _slug: False
        channels = self._channels

        def _check(slug: str) -> bool:
            norm = str(slug or "").strip().lower()
            if norm in slugs:
                return True
            ch = channels.get(norm) or {}
            return any(
                str(ch.get(f) or "").strip().lower() in slugs
                for f in ("drm_id", "channel_id")
                if ch.get(f)
            )

        return _check

    def has_clearkey_for_slug(self, slug: str) -> bool:
        keys_map, slugs = self._load_vault()
        if not keys_map:
            return False
        norm = str(slug or "").strip().lower()
        if norm in slugs:
            return True
        ch = self._channels.get(norm) or {}
        return any(str(ch.get(f) or "").strip().lower() in slugs for f in ("drm_id", "channel_id") if ch.get(f))

    def get_state_version(self) -> str:
        # Sólo existencia booleana para archivos de sesión (evita invalidar _m3u_cache en cada refresh);
        # mtime+size para bóveda ClearKey y catálogo de canales.
        parts = [
            self.get_role(),
            get_addon_setting("dgo_widevine_fallback", "false").strip().lower(),
            "1" if self._p(DGO_PUBLIC_SESSION_FILENAME).is_file() else "0",
            "1" if self._p(DGO_DEVICE_CREDS_FILENAME).is_file() else "0",
        ]
        for p in (self._p(DGO_KEYS_VAULT_FILENAME), self.channels_path):
            try:
                st = p.stat()
                parts.append(f"{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                parts.append("0:0")
        return "|".join(parts)

    def renew_device_session(self, force: bool = False) -> bool:
        """Refresh autonomous ``device_owner`` session using local 0600 credentials only.

        Returns ``True`` only when a renewal was actually performed and persisted;
        returns ``False`` when the session is already valid (no-op) or on error.
        """
        if self.get_role() != "device_owner":
            return False
        blocked, hard_reauth = self._circuit_state()
        if blocked and (hard_reauth or not force):
            return False
        with self._refresh_lock:
            creds_path = self._p(DGO_DEVICE_CREDS_FILENAME)
            creds = self._read_json(creds_path)
            if not creds:
                return False
            rt, dev_id = str(creds.get("refresh_token") or "").strip(), str(creds.get("device_id") or "").strip()
            if not rt or not dev_id:
                return False
            claims = extract_jwt_claims(str(creds.get("id_token") or ""))
            now = self._now()
            exp = self._session_exp(creds)
            try:
                iat = float(claims.get("iat") or 0.0)
            except (TypeError, ValueError):
                iat = 0.0
            try:
                jwt_exp = float(claims.get("exp") or exp or 0.0)
            except (TypeError, ValueError):
                jwt_exp = float(exp or 0.0)
            if iat > 0.0 and jwt_exp > iat:
                token_ttl = jwt_exp - iat
                margin = min(86400.0, max(1800.0, token_ttl * 0.5))
            else:
                margin = 86400.0 if (exp - now) > 86400.0 else 7200.0
            if not force and exp > (now + margin):
                return False
            uses_mso = "sm-dgo.vrioservices.com" in str(claims.get("iss") or "").lower() or str(creds.get("token_endpoint") or "").strip().lower() == MSO_TOKEN_ENDPOINT.lower()
            if uses_mso and claims.get("deviceId"):
                dev_id = str(claims["deviceId"]).strip()
            headers = {
                "Content-Type": "application/json", "x-device-id": dev_id,
                "x-client-type": str(creds.get("client_type") or "web"), "x-client-id": str(creds.get("client_id") or "web"),
                "x-client-version": str(creds.get("client_version") or "3.69.0"), "x-environment": str(creds.get("environment") or "prd"),
                "x-app": str(creds.get("app") or "dgo"), "User-Agent": DGO_USER_AGENT,
            }
            if uses_mso:
                endpoint = MSO_TOKEN_ENDPOINT
                headers.update({"Origin": "https://www.directvgo.com", "Referer": "https://www.directvgo.com/"})
                bu, mso_p = str(claims.get("businessUnit") or "").strip(), str(claims.get("msoProvider") or "").strip()
                if bu:
                    headers["x-business-unit-type"] = bu
                if mso_p and "mso" in bu.lower():
                    headers["x-mso-provider"] = mso_p
                if str(creds.get("profile_token") or "").strip():
                    headers["x-profile-token"] = str(creds["profile_token"]).strip()
            else:
                endpoint = TBX_TOKEN_ENDPOINT
                ba, ak = str(creds.get("oauth_basic_auth") or "").strip(), str(creds.get("oauth_api_key") or "").strip()
                if not ba or not ak:
                    log_warn("dgo_device_credentials.json sin oauth_basic_auth/oauth_api_key")
                    self._trip_reauth("missing_oauth_headers")
                    return False
                headers["Authorization"], headers["x-api-key"] = ba, ak

            body = json.dumps({"grantType": "refreshToken", "refreshToken": rt, "region": str(creds.get("region") or "ssla")}).encode("utf-8")
            try:
                resp = self._http_pool.request("POST", endpoint, headers=headers, body=body, timeout=12.0, max_bytes=self._max_response_bytes, retry_reused=False)
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Fallo de red renovando sesión DGO: {type(exc).__name__}")
                self._trip_transient(f"oauth_net_{type(exc).__name__}")
                return False
            self._update_clock(getattr(resp, "headers", None))
            st = int(getattr(resp, "status", 0))
            if st in (400, 401, 403):
                log_warn(f"Renovación DGO rechazada HTTP {st}; circuito abierto")
                self._trip_reauth(f"oauth_http_{st}")
                return False
            if st == 429 or st >= 500 or st != 200:
                hdrs = getattr(resp, "headers", None)
                self._trip_transient(f"oauth_http_{st}", hdrs.get("Retry-After") if hdrs is not None else None)
                return False
            try:
                data = json.loads(bytes(getattr(resp, "body", b"") or b"").decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._trip_transient("oauth_invalid_json")
                return False
            new_tok = str((data or {}).get("id_token") or "").strip()
            if not new_tok:
                self._trip_reauth("oauth_missing_id_token")
                return False
            latest = self._read_json(creds_path) or dict(creds)
            latest["id_token"] = new_tok
            for k in ("access_token", "refresh_token"):
                if data.get(k):
                    latest[k] = str(data[k])
            new_exp = extract_jwt_claims(new_tok).get("exp")
            if new_exp:
                latest["exp"], latest["expires_at"] = int(new_exp), float(new_exp)
            latest["token_generation"] = int(latest.get("token_generation") or 0) + 1
            latest["captured_at"] = int(time.time())
            atomic_write_bytes(creds_path, json.dumps(latest, separators=(",", ":"), ensure_ascii=False).encode("utf-8"), mode=0o600)
            self._clear_circuit()
            log_info("Sesión DGO device_owner renovada atómicamente")
            return True

    def sync_remote_snapshots(self, force: bool = False) -> Dict[str, bool]:
        """Pull public DGO session (snapshot_reader only) and ClearKey vault via ETag."""
        res = {"session": False, "keys": False}
        role = self.get_role()
        # En snapshot_reader el circuit breaker NO bloquea el pull ETag 304 (es la vía de recuperación).
        if role != "snapshot_reader":
            blocked, _ = self._circuit_state()
            if blocked and not force:
                return res
        if role == "snapshot_reader":
            src = get_addon_setting("dgo_session_source", "").strip()
            if src:
                try:
                    prev_fp = _session_identity_fingerprint(self._read_json(self._p(DGO_PUBLIC_SESSION_FILENAME)))
                    if sync_dgo_session_snapshot(self.profile_dir, src, dat_key=get_addon_setting("dgo_session_key", "").strip(), use_etag=True):
                        res["session"] = True
                        self._clear_circuit()
                        new_fp = _session_identity_fingerprint(self._read_json(self._p(DGO_PUBLIC_SESSION_FILENAME)))
                        with self._lock:
                            if new_fp != prev_fp:
                                self._stream_cache.clear()
                                self._manifest_cache.clear()
                                if isinstance(getattr(self, "_drm_token_cache", None), dict):
                                    self._drm_token_cache.clear()
                            else:
                                now_mono = time.monotonic()
                                expired = [k for k, (_, exp_mono) in self._stream_cache.items() if now_mono >= exp_mono]
                                for k in expired:
                                    self._stream_cache.pop(k, None)
                except Exception as exc:  # noqa: BLE001
                    log_warn(f"Sync snapshot DGO falló: {type(exc).__name__}")
        ksrc = get_addon_setting("dgo_keys_source", "").strip()
        if ksrc:
            try:
                if sync_dgo_keys_vault(self.profile_dir, ksrc, dat_key=get_addon_setting("dgo_keys_key", "").strip(), use_etag=True):
                    res["keys"] = True
                    with self._lock:
                        self._vault_sig = None
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Sync bóveda ClearKey DGO falló: {type(exc).__name__}")
        return res

    def _auth_headers(self, session: Dict[str, Any]) -> Dict[str, str]:
        tok = str(session.get("id_token") or "").strip()
        if not tok:
            raise RuntimeError("Falta id_token en sesión DGO")
        h = {
            "authorization": f"Bearer {tok}", "x-environment": str(session.get("environment") or "prd"),
            "x-app": str(session.get("app") or "dgo"), "x-client-id": str(session.get("client_id") or "web"),
            "x-client-version": str(session.get("client_version") or "3.69.0"), "content-type": "application/json",
            "origin": "https://www.directvgo.com", "referer": "https://www.directvgo.com/", "user-agent": DGO_USER_AGENT,
        }
        if str(session.get("device_id") or "").strip():
            h["x-device-id"] = str(session["device_id"]).strip()
        if str(session.get("profile_token") or "").strip():
            h["x-profile-token"] = str(session["profile_token"]).strip()
        return h

    def _ensure_session(self) -> Dict[str, Any]:
        sess = self._load_session()
        exp = self._session_exp(sess) if sess else 0.0
        if sess is None or not str(sess.get("id_token") or "").strip() or (exp and exp <= self._now() + self.SAFETY_MARGIN):
            if self.get_role() == "device_owner":
                self.renew_device_session(force=False)
            else:
                self.sync_remote_snapshots(force=False)
            sess = self._load_session()
            exp = self._session_exp(sess) if sess else 0.0
        if not sess or not str(sess.get("id_token") or "").strip():
            raise RuntimeError("Sesión DGO no disponible o expirada")
        if exp and exp <= self._now():
            raise RuntimeError("Sesión DGO expirada")
        return sess

    def resolve_stream_url(self, slug: str, manifest_type: Optional[str] = None, force_refresh: bool = False) -> str:
        """Resolve a signed DASH or HLS stream URL via DGO Authorizer (single-flight per slug)."""
        norm = re.sub(r"\.(mpd|m3u8)$", "", str(slug or ""), flags=re.IGNORECASE).strip().lower()
        ch = self._channels.get(norm)
        if not ch:
            raise ValueError(f"Canal DGO no mapeado: {norm}")
        req_type = (manifest_type or str(ch.get("manifest_type") or "dash")).lower()
        if req_type not in ("dash", "hls"):
            raise ValueError(f"Tipo de manifiesto DGO inválido: {req_type}")
        ckey = f"{norm}:{req_type}"
        if not force_refresh:
            with self._lock:
                hit = self._stream_cache.get(ckey)
                if hit and time.monotonic() < hit[1]:
                    return hit[0]
                self._stream_cache.pop(ckey, None)

        with self._slug_inflight_lock(self._stream_inflight_guard, self._stream_inflight_locks, ckey):
            if not force_refresh:
                with self._lock:
                    hit = self._stream_cache.get(ckey)
                    if hit and time.monotonic() < hit[1]:
                        return hit[0]
                    self._stream_cache.pop(ckey, None)

            with self._lock:
                until = self._slug_backoff_until.get(norm, 0.0)
                if until:
                    if time.monotonic() < until:
                        raise DgoChannelUnavailableError(f"Cooldown activo tras HTTP 422 SCLPC para {norm}")
                    self._slug_backoff_until.pop(norm, None)

            sess = self._ensure_session()
            payload = json.dumps({"delay": 0, "mobileNetwork": False, "isLive": True, "contentId": ch["channel_id"]}).encode("utf-8")
            resp = self._http_pool.request("POST", AUTHORIZER_ENDPOINT, headers=self._auth_headers(sess), body=payload, timeout=8.0, max_bytes=self._max_response_bytes)
            self._update_clock(getattr(resp, "headers", None))

            if int(resp.status) in (401, 403):
                role = self.get_role()
                recovered = self.renew_device_session(force=True) if role == "device_owner" else self.sync_remote_snapshots(force=False).get("session", False)
                if recovered:
                    fresh = self._load_session()
                    if fresh and str(fresh.get("id_token") or "").strip():
                        resp = self._http_pool.request("POST", AUTHORIZER_ENDPOINT, headers=self._auth_headers(fresh), body=payload, timeout=8.0, max_bytes=self._max_response_bytes)
                        self._update_clock(getattr(resp, "headers", None))
                elif role == "snapshot_reader":
                    self._trip_transient(f"authorizer_http_{resp.status}")

            if int(resp.status) == 422:
                cooldown = SCLPC_COOLDOWN_SECONDS
                hdrs = getattr(resp, "headers", None)
                ra_raw = (hdrs.get("Retry-After") or hdrs.get("retry-after")) if hdrs is not None else None
                if ra_raw is not None:
                    try:
                        cooldown = max(15.0, min(300.0, float(str(ra_raw).strip())))
                    except (TypeError, ValueError):
                        pass
                body_text = bytes(getattr(resp, "body", b"") or b"").decode("utf-8", errors="replace")
                try:
                    parsed_err = json.loads(body_text) if body_text.strip() else {}
                except (ValueError, TypeError):
                    parsed_err = {}
                err_blob = (
                    " ".join(str(parsed_err.get(k) or "") for k in ("code", "error", "errorCode", "message", "detail"))
                    if isinstance(parsed_err, dict)
                    else ""
                )
                combined_blob = f"{err_blob} {body_text}".lower()
                is_sclpc = any(
                    tok in combined_blob
                    for tok in ("sclpc", "session limit", "max sessions", "concurrent", "limite de sesiones", "límite de sesiones")
                )
                with self._lock:
                    self._slug_backoff_until[norm] = time.monotonic() + cooldown
                reason = "SCLPC" if is_sclpc else "HTTP 422"
                log_warn(f"DGO Authorizer {reason} para {norm}; cooldown por slug {int(cooldown)}s")
                raise DgoChannelUnavailableError(f"DGO Authorizer {reason} para {norm}")

            if int(resp.status) != 200:
                raise RuntimeError(f"DGO Authorizer HTTP {resp.status} para {norm}")
            data = json.loads(bytes(resp.body or b"").decode("utf-8"))
            manifests = data.get("manifest") or {}
            dash_u, hls_u = (manifests.get("dash") or {}).get("primary"), (manifests.get("hls") or {}).get("primary")
            url, actual = (dash_u, "dash") if req_type == "dash" else (hls_u, "hls")
            if not url and manifest_type is None:
                url, actual = (hls_u, "hls") if req_type == "dash" else (dash_u, "dash")
            if not url:
                raise RuntimeError(f"DGO sin URL {req_type.upper()} para {norm}")
            if actual == "dash":
                url = _set_dash_da(url, "0")

            drm_id = str(data.get("drmId") or ch.get("drm_id") or "").strip().lower()
            auth_tok = str(data.get("authorization") or "").strip()
            if auth_tok and drm_id:
                dexp = float(extract_jwt_claims(auth_tok).get("exp") or 0.0)
                dttl = max(0.0, min(self.DEFAULT_TTL, dexp - self._now() - self.SAFETY_MARGIN)) if dexp else self.DEFAULT_TTL
                if dttl > 0:
                    with self._lock:
                        self._drm_token_cache[drm_id] = (auth_tok, time.monotonic() + dttl)
            sttl = _signed_url_ttl(url, self.DEFAULT_TTL, self.SAFETY_MARGIN, self._now())
            with self._lock:
                self._stream_cache[f"{norm}:{actual}"] = (url, time.monotonic() + sttl)
            return url

    def get_manifest(self, slug: str, prefer_clearkey: bool = True) -> bytes:
        """Fetch and rewrite a DASH MPD (single-flight & single-parse ET.fromstring)."""
        norm = re.sub(r"\.(mpd|m3u8)$", "", str(slug or ""), flags=re.IGNORECASE).strip().lower()
        ch = self._channels.get(norm)
        if not ch:
            raise ValueError(f"Canal DGO no mapeado: {norm}")
        if str(ch.get("manifest_type") or "dash").lower() != "dash":
            raise ValueError(f"Canal DGO '{norm}' no es DASH")

        ckey = f"{norm}:{'ck' if prefer_clearkey else 'wv'}"
        stream_url = self.resolve_stream_url(norm, manifest_type="dash")
        with self._lock:
            hit = self._manifest_cache.get(ckey)
            if hit and hit[0] == stream_url and time.monotonic() < hit[2]:
                self._manifest_cache.move_to_end(ckey)
                return hit[1]
            self._manifest_cache.pop(ckey, None)

        with self._slug_inflight_lock(self._manifest_inflight_guard, self._manifest_inflight_locks, ckey):
            with self._lock:
                hit = self._manifest_cache.get(ckey)
                if hit and hit[0] == stream_url and time.monotonic() < hit[2]:
                    self._manifest_cache.move_to_end(ckey)
                    return hit[1]
                self._manifest_cache.pop(ckey, None)

            req_hdrs = {"User-Agent": DGO_USER_AGENT, "Origin": "https://www.directvgo.com", "Referer": "https://www.directvgo.com/"}
            raw_mpd: Optional[bytes] = None
            final_url, last_st = stream_url, 0
            for rnd in range(2):
                da1 = _set_dash_da(stream_url, "1")
                for cand in ([stream_url, da1] if da1 != stream_url else [stream_url]):
                    resp = self._http_pool.request("GET", cand, headers=req_hdrs, timeout=8.0, max_bytes=self._max_response_bytes + 1, follow_redirects=True)
                    last_st = int(resp.status)
                    if last_st == 200 and resp.body:
                        if len(resp.body) > self._max_response_bytes:
                            raise RuntimeError("MPD DGO supera tamaño máximo permitido")
                        raw_mpd, final_url = bytes(resp.body), getattr(resp, "final_url", "") or cand
                        break
                    if last_st not in (401, 403):
                        raise RuntimeError(f"Error HTTP {last_st} descargando MPD DGO")
                if raw_mpd is not None:
                    break
                if rnd == 0:
                    stream_url = self.resolve_stream_url(norm, manifest_type="dash", force_refresh=True)
            if raw_mpd is None:
                raise RuntimeError(f"Akamai rechazó MPD DGO ({last_st}) para {norm}")

            root = ET.fromstring(raw_mpd)
            _prune_to_live_period(root)
            ttl = _manifest_cache_ttl_from_root(root)

            ck_kid = ""
            if prefer_clearkey:
                kids, has_drm = _inspect_live_root_drm(root)
                if kids:
                    keys = self.get_clearkey_map()
                    if not all(k in keys for k in kids):
                        raise DgoChannelUnavailableError(f"Claves ClearKey no disponibles para {norm}")
                    ck_kid = kids[0]
                elif has_drm:
                    raise DgoChannelUnavailableError(f"Claves ClearKey no disponibles para {norm}")

            rewritten = _rewrite_dgo_mpd_root(
                root, final_url, clearkey_default_kid=ck_kid, already_pruned=True
            )
            if ttl > 0:
                with self._lock:
                    self._manifest_cache[ckey] = (stream_url, rewritten, time.monotonic() + ttl)
                    self._manifest_cache.move_to_end(ckey)
                    while len(self._manifest_cache) > self._manifest_cache_max:
                        self._manifest_cache.popitem(last=False)
            return rewritten

    def _get_drm_token(self, norm: str, drm_id: str, force_refresh: bool = False) -> str:
        nid = drm_id.strip().lower()
        if not force_refresh:
            with self._lock:
                hit = self._drm_token_cache.get(nid)
                if hit and time.monotonic() < hit[1]:
                    return hit[0]
                self._drm_token_cache.pop(nid, None)
        self.resolve_stream_url(norm, manifest_type="dash", force_refresh=True)
        with self._lock:
            hit = self._drm_token_cache.get(nid)
            if hit and time.monotonic() < hit[1]:
                return hit[0]
        raise RuntimeError(f"Token DRM DGO no disponible para {drm_id}")

    def handle_license_request(
        self, slug: str, body: bytes, widevine_fallback: bool = False
    ) -> Tuple[int, bytes, Dict[str, str]]:
        """Handle local W3C ClearKey JSON or optional Widevine CPIX binary challenge."""
        raw = bytes(body or b"")
        jh = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        if raw.lstrip().startswith(b"{"):
            if len(raw) > 4096:
                return 413, b'{"error":"clearkey_request_too_large"}', jh
            st, pl = build_clearkey_w3c_response(raw, self.get_clearkey_map())
            return st, pl, jh
        if not widevine_fallback:
            return 403, b'{"error":"widevine_fallback_disabled"}', jh
        if not raw:
            return 400, b'{"error":"empty_license_challenge"}', jh
        if len(raw) > 1024 * 1024:
            return 413, b'{"error":"license_request_too_large"}', jh

        norm = re.sub(r"\.(mpd|m3u8)$", "", str(slug or ""), flags=re.IGNORECASE).strip().lower()
        ch = self._channels.get(norm)
        if not ch or not ch.get("drm_id"):
            raise ValueError(f"Canal DGO sin drm_id: {norm}")
        drm_id = str(ch["drm_id"])
        sess = self._load_session() or {}
        url = f"{CPIX_LICENSE_ENDPOINT}?{urllib.parse.urlencode({'contentId': drm_id})}"
        oh = {"Content-Type": "application/octet-stream", "Cache-Control": "no-store"}
        for attempt in range(2):
            bearer = self._get_drm_token(norm, drm_id, force_refresh=attempt > 0)
            hdrs = {
                "Authorization": f"Bearer {bearer}", "Content-Type": "application/octet-stream",
                "x-device-id": str(sess.get("device_id") or "kodi-flowproxy"),
                "x-client-id": str(sess.get("client_id") or "web"),
                "x-client-version": str(sess.get("client_version") or "3.69.0"),
                "x-app": str(sess.get("app") or "dgo"),
                "Origin": "https://www.directvgo.com", "Referer": "https://www.directvgo.com/",
                "User-Agent": DGO_USER_AGENT,
            }
            resp = self._http_pool.request("POST", url, headers=hdrs, body=raw, timeout=8.0, max_bytes=self._max_response_bytes)
            if int(resp.status) in (401, 403) and attempt == 0:
                continue
            return int(resp.status), bytes(resp.body or b""), oh
        return 502, b"", oh

    def get_status(self) -> Dict[str, Any]:
        """Return sanitized DGO diagnostics without tokens, keys, or secret URLs."""
        role = self.get_role()
        sess = self._load_session()
        has_tok = sess is not None and bool(str(sess.get("id_token") or "").strip())
        exp_ts = self._session_exp(sess) if has_tok and sess else 0.0
        circuit = self._read_circuit()
        blocked, _ = self._circuit_state()
        dash_cnt = sum(1 for c in self._channels.values() if str(c.get("manifest_type") or "dash").lower() == "dash")
        return {
            "enabled": True, "role": role, "configured": has_tok,
            "session_valid": has_tok and (exp_ts == 0.0 or exp_ts > self._now()),
            "session_exp": int(exp_ts) if exp_ts else 0,
            "reauth_required": bool(circuit.get("reauth_required", False)),
            "circuit_open": blocked,
            "circuit_reason": str(circuit.get("reason") or ""),
            "channels": len(self._channels), "dash_channels": dash_cnt,
            "hls_channels": len(self._channels) - dash_cnt,
            "vault_keys": len(self.get_clearkey_map()), "manifest_cache_max": self._manifest_cache_max,
        }

    def clear_caches(self) -> None:
        with self._lock:
            self._stream_cache.clear()
            self._manifest_cache.clear()
            self._drm_token_cache.clear()
            self._slug_backoff_until.clear()
            self._vault_sig = None

    def close(self) -> None:
        self.clear_caches()
        if self._owns_pool and self._http_pool is not None:
            try:
                self._http_pool.close()
            except Exception:
                pass
