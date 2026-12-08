"""
Generador y empalmador EPG XMLTV en streaming para canales lineales y eventos en vivo de Disney+.

Diseñado para el contrato de rendimiento de i96d11 (1,023 MiB RAM / 348 MiB CMA):
- Sin lectura de XMLTV completo en RAM ni expresiones regulares sobre el documento entero.
- Empalme por ventana de cola acotada (<= 32 bytes) y compresión gzip en streaming de 64 KB.
- Sin iconos remotos en XMLTV si no son orígenes locales.
"""

from __future__ import annotations

import datetime
from datetime import timedelta, timezone
import hashlib
import html
import json
import re
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple, Union
import zlib

from ..utils import normalize_iso_timestamp

EPG_STREAM_CHUNK_SIZE = 65536
_TAIL_WINDOW_BYTES = 32
_CLOSING_TV_TAG = b"</tv>"
_BASE_DISNEY_ID_RE = re.compile(
    rb'<(?:channel\s+id|programme\s+[^>]*\bchannel)="(disney-(?:linear|live)-[A-Za-z0-9_-]+)"'
)
_FRAG_BLOCK_RE = re.compile(
    rb'[ \t]*<(channel|programme)\b[^>]*?\b(?:id|channel)="(disney-(?:linear|live)-[A-Za-z0-9_-]+)"[^>]*>.*?</\1>\r?\n?',
    re.DOTALL,
)

TZ_AR = timezone(timedelta(hours=-3))

_DISNEY_PREFIXES = ("disney-linear-", "disney-live-")
_INVALID_XML_CHARS = {i: None for i in range(0x20) if i not in (0x09, 0x0A, 0x0D)}


def _clean_xml_text(value: Any) -> str:
    """Normaliza a str eliminando caracteres de control inválidos en XML 1.0."""
    if value is None:
        return ""
    return str(value).translate(_INVALID_XML_CHARS).strip()


def _normalize_now_utc(now_utc: Optional[Union[datetime.datetime, float, int]]) -> datetime.datetime:
    """Devuelve un datetime aware en UTC."""
    if now_utc is None:
        return datetime.datetime.now(timezone.utc)
    if isinstance(now_utc, (int, float)):
        return datetime.datetime.fromtimestamp(float(now_utc), tz=timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def format_xmltv_utc(dt_obj: datetime.datetime) -> str:
    """Formatea un datetime aware en el estándar XMLTV UTC: YYYYMMDDHHMMSS +0000."""
    utc_dt = dt_obj.astimezone(timezone.utc) if dt_obj.tzinfo else dt_obj.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y%m%d%H%M%S +0000")


def parse_iso_utc(iso_str: Optional[str]) -> Optional[datetime.datetime]:
    """Convierte un timestamp ISO 8601 a datetime aware en UTC."""
    if not iso_str or not isinstance(iso_str, str):
        return None
    cleaned = iso_str.strip()
    if not cleaned:
        return None
    try:
        dt = datetime.datetime.fromisoformat(normalize_iso_timestamp(cleaned))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _is_local_logo(logo: Optional[str]) -> bool:
    """Acepta únicamente logos locales (loopback, file://, special:// o ruta local) y rechaza URLs remotas."""
    if not logo or not isinstance(logo, str):
        return False
    val = logo.strip()
    if not val or val.startswith("//"):
        return False
    if val.startswith("/") or val.startswith("file://") or val.startswith("special://"):
        return True
    lower = val.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        rest = lower.split("://", 1)[1]
        host_port = rest.split("/", 1)[0].split("?", 1)[0]
        if host_port.startswith("[::1]"):
            return True
        host = host_port.split(":", 1)[0]
        return host in ("127.0.0.1", "localhost")
    return False


def _sanitize_local_logo(logo: Optional[str]) -> Optional[str]:
    """Retorna el logo limpio si es local; en caso contrario retorna None."""
    cleaned = _clean_xml_text(logo)
    return cleaned if _is_local_logo(cleaned) else None


def _get_field(item: Any, *names: str) -> Optional[str]:
    """Obtiene el primer atributo o clave no vacía desde un Mapping u objeto."""
    if isinstance(item, Mapping):
        for name in names:
            val = item.get(name)
            cleaned = _clean_xml_text(val)
            if cleaned:
                return cleaned
        return None
    for name in names:
        val = getattr(item, name, None)
        cleaned = _clean_xml_text(val)
        if cleaned:
            return cleaned
    return None


def _extract_meta(item: Any, binding_id: Optional[str] = None) -> Dict[str, Optional[str]]:
    """Extrae metadatos normalizados desde Mapping, BindingRecord o cadena simple."""
    if isinstance(item, str):
        title = _clean_xml_text(item) or None
        return {
            "binding": binding_id,
            "title": title,
            "league": None,
            "description": None,
            "start_time": None,
            "end_time": None,
            "category": None,
            "logo": None,
        }

    if item is None:
        return {
            "binding": binding_id,
            "title": None,
            "league": None,
            "description": None,
            "start_time": None,
            "end_time": None,
            "category": None,
            "logo": None,
        }

    raw_logo = _get_field(item, "logo", "icon", "tvg_logo")
    return {
        "binding": _get_field(item, "binding") or binding_id,
        "title": _get_field(item, "title", "name", "display_name", "internal_title"),
        "league": _get_field(item, "league"),
        "description": _get_field(item, "description", "desc"),
        "start_time": _get_field(item, "start_time"),
        "end_time": _get_field(item, "end_time"),
        "category": _get_field(item, "category"),
        "logo": _sanitize_local_logo(raw_logo),
    }


def _normalize_bindings_map(
    bindings: Union[Mapping[str, Any], Iterable[Any], None],
) -> Dict[str, Any]:
    """Filtra y normaliza bindings disney-linear-* y disney-live-* preservando determinismo."""
    normalized: Dict[str, Any] = {}
    if bindings is None or isinstance(bindings, (str, bytes, bytearray)):
        return normalized

    if isinstance(bindings, Mapping):
        for key, item in bindings.items():
            b_id = _clean_xml_text(key)
            if b_id.startswith(_DISNEY_PREFIXES):
                normalized[b_id] = item
    elif isinstance(bindings, Iterable):
        for item in bindings:
            b_id = _get_field(item, "binding") or ""
            if b_id.startswith(_DISNEY_PREFIXES):
                normalized[b_id] = item

    return normalized


def build_disney_linear_programmes(
    meta: Mapping[str, Optional[str]],
    now_utc: datetime.datetime,
) -> List[Dict[str, Any]]:
    """Construye bloques de 4 h para canales lineales disney-linear-*."""
    clean_title = (meta.get("title") or "Canal Lineal Disney+").strip()
    league = meta.get("league")
    raw_desc = meta.get("description")
    category = meta.get("category") or "Deportes"
    logo = meta.get("logo")

    day_start = datetime.datetime(
        now_utc.year, now_utc.month, now_utc.day, 0, 0, 0, tzinfo=timezone.utc
    )
    max_cutoff = now_utc + timedelta(hours=36)
    progs: List[Dict[str, Any]] = []
    cursor = day_start
    while cursor < max_cutoff:
        nxt = cursor + timedelta(hours=4)
        start_ar = cursor.astimezone(TZ_AR).strftime("%H:%M")
        end_ar = nxt.astimezone(TZ_AR).strftime("%H:%M")
        subtitle = (
            f"{league} • {start_ar} - {end_ar} hs"
            if league
            else f"En Vivo • {start_ar} - {end_ar} hs"
        )
        desc = raw_desc or f"Señal lineal en vivo de {clean_title} ({start_ar} a {end_ar} hs ARG)."
        progs.append(
            {
                "start": cursor,
                "stop": nxt,
                "title": clean_title,
                "subtitle": subtitle,
                "description": desc,
                "category": category,
                "icon": logo,
            }
        )
        cursor = nxt
    return progs


def build_disney_live_programmes(
    meta: Mapping[str, Optional[str]],
    now_utc: datetime.datetime,
) -> List[Dict[str, Any]]:
    """
    Construye bloques EPG para eventos disney-live-*:
    - Si hay start_time (o end_time): previa (12 h), bloque principal (start_time..end_time o +3 h) y post (12 h).
    - Sin timeline: ventanas de 3 h cubriendo desde las 00:00 UTC hasta now_utc + 36 h.
    """
    clean_title = (meta.get("title") or "Evento Disney+").strip()
    league = meta.get("league")
    raw_desc = meta.get("description")
    base_desc = raw_desc or "Transmisión en directo del evento deportivo exclusivo por Disney+ / ESPN."
    category = meta.get("category") or "Deportes"
    logo = meta.get("logo")

    if league and league.lower() not in clean_title.lower():
        main_title = f"{league}: {clean_title}"
    else:
        main_title = clean_title

    start_dt = parse_iso_utc(meta.get("start_time"))
    end_dt = parse_iso_utc(meta.get("end_time"))

    if start_dt is not None and (end_dt is None or end_dt <= start_dt):
        end_dt = start_dt + timedelta(hours=3)
    elif start_dt is None and end_dt is not None:
        start_dt = end_dt - timedelta(hours=3)

    if start_dt is not None and end_dt is not None:
        start_ar = start_dt.astimezone(TZ_AR).strftime("%H:%M")
        end_ar = end_dt.astimezone(TZ_AR).strftime("%H:%M")

        live_subtitle = (
            f"{league} • {start_ar} - {end_ar} hs"
            if league
            else f"En Vivo • {start_ar} - {end_ar} hs"
        )
        live_desc = (
            f"[{league}] Horario: {start_ar} a {end_ar} hs (ARG). {base_desc}"
            if league
            else f"Horario: {start_ar} a {end_ar} hs (ARG). {base_desc}"
        )

        return [
            {
                "start": start_dt - timedelta(hours=12),
                "stop": start_dt,
                "title": f"Previa: {main_title}",
                "subtitle": f"{league} • Inicia {start_ar} hs" if league else f"Inicia {start_ar} hs",
                "description": f"Inicio programado a las {start_ar} hs (ARG). {base_desc}",
                "category": category,
                "icon": logo,
            },
            {
                "start": start_dt,
                "stop": end_dt,
                "title": main_title,
                "subtitle": live_subtitle,
                "description": live_desc,
                "category": category,
                "icon": logo,
            },
            {
                "start": end_dt,
                "stop": end_dt + timedelta(hours=12),
                "title": f"Finalizado: {clean_title}",
                "subtitle": f"{league} • Finalizó {end_ar} hs" if league else f"Finalizó {end_ar} hs",
                "description": f"Transmisión finalizada a las {end_ar} hs (ARG). {base_desc}",
                "category": category,
                "icon": logo,
            },
        ]

    # Sin timeline informado: ventanas de 3 h
    day_start = datetime.datetime(
        now_utc.year, now_utc.month, now_utc.day, 0, 0, 0, tzinfo=timezone.utc
    )
    max_cutoff = now_utc + timedelta(hours=36)
    progs: List[Dict[str, Any]] = []
    cursor = day_start
    while cursor < max_cutoff:
        nxt = cursor + timedelta(hours=3)
        progs.append(
            {
                "start": cursor,
                "stop": nxt,
                "title": f"{main_title} - En Vivo",
                "subtitle": league or "Disney+ / ESPN",
                "description": base_desc,
                "category": category,
                "icon": logo,
            }
        )
        cursor = nxt
    return progs


def _render_programme_block(esc_id: str, prog: Mapping[str, Any]) -> str:
    st_str = format_xmltv_utc(prog["start"])
    sp_str = format_xmltv_utc(prog["stop"])
    lines = [
        f'  <programme start="{st_str}" stop="{sp_str}" channel="{esc_id}">',
        f'    <title lang="es">{html.escape(_clean_xml_text(prog["title"]))}</title>',
    ]
    subtitle = _clean_xml_text(prog.get("subtitle"))
    if subtitle:
        lines.append(f'    <sub-title lang="es">{html.escape(subtitle)}</sub-title>')
    desc = _clean_xml_text(prog.get("description"))
    if desc:
        lines.append(f'    <desc lang="es">{html.escape(desc)}</desc>')
    category = _clean_xml_text(prog.get("category"))
    if category:
        lines.append(f'    <category lang="es">{html.escape(category)}</category>')
    icon = _sanitize_local_logo(prog.get("icon"))
    if icon:
        lines.append(f'    <icon src="{html.escape(icon, quote=True)}" />')
    lines.append("  </programme>")
    return "\n".join(lines)


def render_disney_xmltv_fragment(
    bindings: Union[Mapping[str, Any], Iterable[Any], None],
    now_utc: Optional[Union[datetime.datetime, float, int]] = None,
) -> Tuple[bytes, bytes]:
    """
    Genera fragmentos XMLTV (channels_bytes, programmes_bytes) en UTF-8 para
    canales disney-linear-* (ventanas de 4 h) y eventos disney-live-* (start_time/end_time o 3 h).
    """
    norm_map = _normalize_bindings_map(bindings)
    if not norm_map:
        return b"", b""

    ref_utc = _normalize_now_utc(now_utc)
    channel_blocks: List[str] = []
    programme_blocks: List[str] = []

    for binding_id in sorted(norm_map.keys()):
        meta = _extract_meta(norm_map[binding_id], binding_id=binding_id)
        is_linear = binding_id.startswith("disney-linear-")
        default_name = "Canal Lineal Disney+" if is_linear else "Evento Disney+"
        display_name = meta.get("title") or default_name

        esc_id = html.escape(binding_id, quote=True)
        esc_name = html.escape(display_name)
        ch_lines = [
            f'  <channel id="{esc_id}">',
            f'    <display-name lang="es">{esc_name}</display-name>',
        ]
        if meta.get("logo"):
            ch_lines.append(f'    <icon src="{html.escape(str(meta["logo"]), quote=True)}" />')
        ch_lines.append("  </channel>")
        channel_blocks.append("\n".join(ch_lines))

        progs = (
            build_disney_linear_programmes(meta, ref_utc)
            if is_linear
            else build_disney_live_programmes(meta, ref_utc)
        )
        for prog in progs:
            programme_blocks.append(_render_programme_block(esc_id, prog))

    channels_bytes = ("\n".join(channel_blocks) + "\n").encode("utf-8") if channel_blocks else b""
    programmes_bytes = ("\n".join(programme_blocks) + "\n").encode("utf-8") if programme_blocks else b""
    return channels_bytes, programmes_bytes


def render_combined_disney_xmltv_fragment(
    bindings: Union[Mapping[str, Any], Iterable[Any], None],
    now_utc: Optional[Union[datetime.datetime, float, int]] = None,
) -> bytes:
    """Retorna channels_bytes + programmes_bytes listos para insertar antes de </tv>."""
    channels_bytes, programmes_bytes = render_disney_xmltv_fragment(bindings, now_utc=now_utc)
    if not channels_bytes and not programmes_bytes:
        return b""
    return channels_bytes + programmes_bytes


def compute_disney_epg_sig(
    bindings: Union[Mapping[str, Any], Iterable[Any], None],
) -> str:
    """Calcula un hash corto estable de los bindings Disney relevantes para el ETag."""
    norm_map = _normalize_bindings_map(bindings)
    canonical: List[Dict[str, Optional[str]]] = []
    for binding_id in sorted(norm_map.keys()):
        meta = _extract_meta(norm_map[binding_id], binding_id=binding_id)
        canonical.append(
            {
                "binding": binding_id,
                "title": meta.get("title"),
                "league": meta.get("league"),
                "description": meta.get("description"),
                "start_time": meta.get("start_time"),
                "end_time": meta.get("end_time"),
                "category": meta.get("category"),
                "logo": meta.get("logo"),
            }
        )
    payload = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:12]


def _iter_bytes_in_chunks(data: bytes, chunk_size: int = EPG_STREAM_CHUNK_SIZE) -> Iterator[bytes]:
    if not data:
        return
    if len(data) <= chunk_size:
        yield data
        return
    for offset in range(0, len(data), chunk_size):
        yield data[offset : offset + chunk_size]


def iter_spliced_xmltv_chunks(
    chunk_iter: Iterable[bytes],
    fragment_bytes: bytes,
) -> Iterator[bytes]:
    """
    Inserta fragment_bytes justo antes de la última aparición de b'</tv>' en streaming,
    manteniendo una ventana de cola acotada (<= 32 bytes) para manejar b'</tv>' partido
    entre dos chunks. Si fragment_bytes está vacío, reenvía los chunks sin copiar ni bufferizar.
    """
    if not fragment_bytes:
        for chunk in chunk_iter:
            yield chunk
        return

    tail = b""
    scan_tail = b""
    seen_disney_ids: set = set()
    for raw_chunk in chunk_iter:
        if not raw_chunk:
            continue
        chunk = raw_chunk if isinstance(raw_chunk, bytes) else bytes(raw_chunk)

        if b"disney-" in chunk or b"disney-" in scan_tail or b"<channel" in scan_tail:
            scan_buf = scan_tail + chunk
            for m in _BASE_DISNEY_ID_RE.finditer(scan_buf):
                seen_disney_ids.add(m.group(1))
        scan_tail = chunk[-128:]

        if len(chunk) >= _TAIL_WINDOW_BYTES:
            out = (tail + chunk[:-_TAIL_WINDOW_BYTES]) if tail else chunk[:-_TAIL_WINDOW_BYTES]
            tail = chunk[-_TAIL_WINDOW_BYTES:]
            if out:
                yield out
        else:
            combined = tail + chunk
            if len(combined) > _TAIL_WINDOW_BYTES:
                yield combined[:-_TAIL_WINDOW_BYTES]
                tail = combined[-_TAIL_WINDOW_BYTES:]
            else:
                tail = combined

    if not tail:
        return

    close_idx = tail.rfind(_CLOSING_TV_TAG)
    if close_idx == -1:
        yield tail
        return

    filtered_fragment = (
        _FRAG_BLOCK_RE.sub(
            lambda m: b"" if m.group(2) in seen_disney_ids else m.group(0),
            fragment_bytes,
        )
        if seen_disney_ids
        else fragment_bytes
    )

    before = tail[:close_idx]
    after = tail[close_idx:]
    if before:
        yield before
    if filtered_fragment:
        yield from _iter_bytes_in_chunks(filtered_fragment, EPG_STREAM_CHUNK_SIZE)
    if after:
        yield after


def iter_gzip_xmltv_chunks(
    raw_chunk_iter: Iterable[bytes],
    compresslevel: int = 6,
) -> Iterator[bytes]:
    """Comprime un stream XMLTV al vuelo en chunks usando memLevel=5 (contrato i96d11)."""
    comp = zlib.compressobj(compresslevel, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5)
    for raw_chunk in raw_chunk_iter:
        if not raw_chunk:
            continue
        out = comp.compress(raw_chunk)
        if out:
            yield out
    tail = comp.flush()
    if tail:
        yield tail
