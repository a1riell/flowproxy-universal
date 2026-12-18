"""
Módulo EPG de Telecom Flow: Generación y servicio de XMLTV nativo Flow para Kodi.
"""

from __future__ import annotations

import gc
import datetime
from datetime import timezone
import email.utils
import gzip
import hashlib
import html
import json
import logging
import os
from pathlib import Path
import re
import ssl
import threading
import time
from typing import Any, Callable, List, Optional, Tuple
import urllib.request
import urllib.error
import zlib

from .fs_utils import atomic_replace_file
from .lan_mirror import (
    build_lan_mirror_url,
    open_lan_mirror_url,
    record_mirror_failure,
    record_mirror_success,
    reset_mirror_state,
)
from .prewarm_store import get_epg_saved_at, update_epg_snapshot_meta
from .utils import (create_insecure_ssl_context, create_verified_ssl_context,
                    get_addon_profile_dir, get_addon_setting,
                    log_info, log_warn, validate_not_forbidden_epg)

try:
    from .device_profile import get_device_profile, resolve_bool_with_profile
except ImportError:
    get_device_profile = None

    def resolve_bool_with_profile(value, default):
        return default if str(value).lower() == "auto" else str(value).lower() in ("true", "1", "yes")

logger = logging.getLogger("flowproxy_epg")

TZ_ARG = timezone(datetime.timedelta(hours=-3))

REMOTE_EPG_FALLBACK_URL = ""
EPG_MAX_AGE_SECONDS = 12 * 3600
EPG_RETRY_COOLDOWN_SECONDS = 120.0
EPG_GZ_PREFER_LAG_SECONDS = 60.0
EPG_DOWNLOAD_CHUNK_SIZE = 16384
EPG_SANITIZE_CHUNK_SIZE = 65536
MIN_EPG_BYTES = 50000
#: Timeout acotado del primer intento contra el mirror LAN del EPG.
EPG_MIRROR_TIMEOUT_SECONDS = 4.0
USER_AGENT = "FlowProxy/2.0 (XMLTV; compatible; stdlib)"

_ICON_TAG_START_RE = re.compile(rb"<icon(?=\s|>|/)", re.IGNORECASE)
_ICON_CLOSE_RE = re.compile(rb"</icon\s*>", re.IGNORECASE)
_ICON_SRC_REMOTE_RE = re.compile(
    rb"""\bsrc\s*=\s*(?:"https?://[^"]*"|'https?://[^']*')""",
    re.IGNORECASE,
)
_MAX_PENDING_ICON_BYTES = 8192


def strip_remote_epg_icons(chunk: bytes, pending: bytes = b"") -> Tuple[bytes, bytes]:
    """
    Elimina en streaming etiquetas ``<icon src="http(s)://..."/>`` y
    ``<icon src="http(s)://...">...</icon>`` manteniendo ``pending`` acotado.
    """
    data = pending + chunk if pending else chunk
    if not data:
        return b"", b""

    out_parts: List[bytes] = []
    pos = 0
    n = len(data)

    while pos < n:
        m = _ICON_TAG_START_RE.search(data, pos)
        if m is None:
            last_lt = data.rfind(b"<", pos)
            if last_lt != -1 and (n - last_lt) <= 5:
                tail_lower = data[last_lt:].lower()
                if b"<icon".startswith(tail_lower):
                    out_parts.append(data[pos:last_lt])
                    return b"".join(out_parts), data[last_lt:]
            out_parts.append(data[pos:])
            return b"".join(out_parts), b""

        start = m.start()
        gt = data.find(b">", m.end())
        if gt == -1:
            if (n - start) > _MAX_PENDING_ICON_BYTES:
                out_parts.append(data[pos:start + 1])
                pos = start + 1
                continue
            out_parts.append(data[pos:start])
            return b"".join(out_parts), data[start:]

        is_self_closing = data[gt - 1:gt] == b"/"
        if is_self_closing:
            tag_end = gt + 1
        else:
            close_m = _ICON_CLOSE_RE.search(data, gt + 1)
            if close_m is None:
                if (n - start) > _MAX_PENDING_ICON_BYTES:
                    out_parts.append(data[pos:gt + 1])
                    pos = gt + 1
                    continue
                out_parts.append(data[pos:start])
                return b"".join(out_parts), data[start:]
            tag_end = close_m.end()

        if _ICON_SRC_REMOTE_RE.search(data[start:gt + 1]) is None:
            out_parts.append(data[pos:tag_end])
            pos = tag_end
            continue

        ws_after = tag_end
        while ws_after < n and data[ws_after:ws_after + 1] in (b" ", b"\t"):
            ws_after += 1
        has_nl_after = False
        nl_end = ws_after
        if data[ws_after:ws_after + 2] == b"\r\n":
            has_nl_after = True
            nl_end = ws_after + 2
        elif data[ws_after:ws_after + 1] == b"\n":
            has_nl_after = True
            nl_end = ws_after + 1

        ws_before = start
        while ws_before > pos and data[ws_before - 1:ws_before] in (b" ", b"\t"):
            ws_before -= 1
        at_line_start = (ws_before > pos and data[ws_before - 1:ws_before] == b"\n") or (
            ws_before == pos and (not out_parts or out_parts[-1].endswith(b"\n"))
        )

        if at_line_start and has_nl_after:
            out_parts.append(data[pos:ws_before])
            pos = nl_end
        else:
            out_parts.append(data[pos:start])
            pos = tag_end

    return b"".join(out_parts), b""


def flush_remote_epg_icons(pending: bytes) -> bytes:
    """Libera cualquier resto pendiente al alcanzar EOF."""
    return pending


def _resolve_strip_remote_icons(explicit: Optional[bool] = None) -> bool:
    """Resuelve si deben eliminarse etiquetas ``<icon>`` remotas del EPG XMLTV."""
    if explicit is not None:
        return bool(explicit)
    raw = get_addon_setting("local_logos_only", "auto")
    default = False
    if get_device_profile is not None:
        try:
            profile = get_device_profile()
            default = bool(getattr(profile, "local_logos_only_default", False))
        except Exception:
            default = False
    return bool(resolve_bool_with_profile(raw, default))


def _cleanup_stale_epg_temps(
    profile_dir: Optional[Path] = None, max_age_seconds: float = 3600.0
) -> int:
    """Elimina archivos temporales huérfanos ``.epg.xml*.tmp-*`` con antigüedad > max_age_seconds."""
    try:
        target_dir = Path(profile_dir) if profile_dir is not None else get_addon_profile_dir()
        if not target_dir.is_dir():
            return 0
    except OSError:
        return 0
    cutoff = time.time() - max(0.0, float(max_age_seconds))
    removed = 0
    try:
        for entry in target_dir.glob(".epg.xml*.tmp-*"):
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    entry.unlink()
                    removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def _atomic_write_bytes(target: Path, payload: bytes) -> None:
    """Escribe bytes de forma atómica mediante archivo .tmp y os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.tmp-{os.getpid()}-{threading.get_ident()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(payload)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


class FlowEPGProvider:
    """Proveedor y generador de guía XMLTV oficial de Telecom Flow."""

    def __init__(
        self,
        strip_remote_icons: Optional[bool] = None,
        on_first_epg_ready: Optional[Callable[[], Any]] = None,
    ):
        self._explicit_strip_remote_icons = strip_remote_icons
        # Callback opcional que se ejecuta una sola vez tras la primera descarga
        # válida del EPG en un arranque limpio (sin XMLTV previo en disco).
        self.on_first_epg_ready = on_first_epg_ready
        self._first_epg_ready_lock = threading.Lock()
        self._first_epg_ready_done = False
        self.enabled = get_addon_setting("enable_epg", "true").strip().lower() not in ("false", "0", "no")
        self.epg_source = get_addon_setting("epg_source", "").strip()
        if self.epg_source:
            validate_not_forbidden_epg(self.epg_source)
        self.strip_remote_icons = _resolve_strip_remote_icons(strip_remote_icons)
        self._sanitized_checked: bool = False
        self._cache_lock = threading.Lock()
        self._cached_xml: Optional[bytes] = None
        self._cached_gz: Optional[bytes] = None
        self._synthetic_hour_bucket: Optional[int] = None
        self._synthetic_xml: Optional[bytes] = None
        self._synthetic_gz: Optional[bytes] = None
        self._synthetic_mtime: float = 0.0
        # Metadatos del archivo en disco; None cuando no hay archivo externo activo
        self._disk_path: Optional[Path] = None
        self._disk_is_gz: Optional[bool] = None
        self._disk_mtime: float = 0.0
        self._disk_size: int = 0
        self._etag: str = ""
        self._last_generated: float = 0.0
        self._channels_file = Path(__file__).resolve().parent / "flow_channels.json"
        self._refresh_lock = threading.Lock()
        self._refresh_in_flight: bool = False
        self._refresh_thread_id: Optional[int] = None
        self._last_download_attempt: Optional[float] = None
        _cleanup_stale_epg_temps()

    def refresh_settings(self) -> None:
        """Relee ajustes EPG (enable_epg, epg_source, local_logos_only) en caliente."""
        reset_mirror_state()
        new_enabled = get_addon_setting("enable_epg", "true").strip().lower() not in ("false", "0", "no")
        new_source = get_addon_setting("epg_source", "").strip()
        if new_source:
            validate_not_forbidden_epg(new_source)
        new_strip = _resolve_strip_remote_icons(self._explicit_strip_remote_icons)
        with self._cache_lock:
            changed = (
                new_enabled != self.enabled
                or new_source != self.epg_source
                or new_strip != self.strip_remote_icons
            )
            self.enabled = new_enabled
            self.epg_source = new_source
            self.strip_remote_icons = new_strip
            if changed:
                self._cached_xml = None
                self._cached_gz = None
                self._clear_disk_meta_locked()
                self._clear_synthetic_cache_locked()
                self._sanitized_checked = False

    def set_on_first_epg_ready(self, callback: Optional[Callable[[], Any]]) -> None:
        """Registra el callback opcional de primera recarga suave de PVR."""
        self.on_first_epg_ready = callback

    def _notify_first_epg_ready(self) -> None:
        """Ejecuta una única vez la recarga suave tras el primer EPG real.

        Si no se registró un callback explícito se reutiliza ``kodi_rpc`` en modo
        no bloqueante (``require_settled=False``). Fuera de Kodi o en tests la
        llamada es inocua; cualquier fallo se silencia para no afectar la
        descarga del EPG.
        """
        with self._first_epg_ready_lock:
            if self._first_epg_ready_done:
                return
            self._first_epg_ready_done = True
            callback = self.on_first_epg_ready
        succeeded = False
        if callable(callback):
            try:
                succeeded = callback() is not False
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Callback on_first_epg_ready falló: {type(exc).__name__}")
        else:
            try:
                from .kodi_rpc import reload_iptv_simple

                succeeded = reload_iptv_simple(require_settled=False) is not False
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Recarga PVR tras primer EPG omitida: {type(exc).__name__}")
        if not succeeded:
            with self._first_epg_ready_lock:
                self._first_epg_ready_done = False

    def _find_external_epg(self) -> Optional[Path]:
        candidates = [
            get_addon_profile_dir() / "epg.xml",
            get_addon_profile_dir() / "epg.xml.gz",
        ]
        try:
            home_dir: Optional[Path] = Path.home()
        except (RuntimeError, OSError):
            home_dir = None
        if home_dir is not None:
            candidates.extend([
                home_dir / ".flow_cache" / "epg.xml",
                home_dir / ".flow_cache" / "epg.xml.gz",
            ])
        if self.epg_source and not self.epg_source.lower().startswith(("http://", "https://")):
            candidates.insert(0, Path(self.epg_source).expanduser())
        best_xml: Optional[Tuple[float, Path]] = None
        best_gz: Optional[Tuple[float, Path]] = None
        for p in candidates:
            try:
                if p.is_file():
                    st = p.stat()
                    if st.st_size > 1000:
                        item = (st.st_mtime, p)
                        if p.name.endswith(".gz"):
                            if best_gz is None or item[0] > best_gz[0]:
                                best_gz = item
                        else:
                            if best_xml is None or item[0] > best_xml[0]:
                                best_xml = item
            except OSError:
                continue

        if best_gz is not None and best_xml is not None:
            # Preferir epg.xml.gz salvo que epg.xml sea más reciente por >60 s
            if best_gz[0] >= best_xml[0] - EPG_GZ_PREFER_LAG_SECONDS:
                return best_gz[1]
            return best_xml[1]
        if best_gz is not None:
            return best_gz[1]
        if best_xml is not None:
            return best_xml[1]
        return None

    def _in_cooldown_locked(self, now_mono: float, force: bool) -> bool:
        """Indica si el cooldown de reintento está activo (debe llamarse con _refresh_lock)."""
        return (
            not force
            and self._last_download_attempt is not None
            and (now_mono - self._last_download_attempt) < EPG_RETRY_COOLDOWN_SECONDS
        )

    @staticmethod
    def _read_stream_chunk(resp) -> Tuple[bytes, bool]:
        """Lee un chunk acotado del stream HTTP, tolerando mocks sin argumento."""
        try:
            return resp.read(EPG_DOWNLOAD_CHUNK_SIZE), True
        except TypeError:
            return resp.read(), False

    def _download_epg_fallback(
        self,
        force: bool = False,
        ssl_context: Optional[ssl.SSLContext] = None,
        min_bytes: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
        fsync: bool = False,
    ) -> Optional[Path]:
        """Descarga EPG XMLTV en streaming de chunks hacia .tmp y lo reemplaza atómicamente."""
        source_url = self.epg_source if self.epg_source.lower().startswith("https://") else REMOTE_EPG_FALLBACK_URL
        if not source_url:
            return None

        now_mono = time.monotonic()
        owns_flight = False
        with self._refresh_lock:
            owns_flight = (
                self._refresh_in_flight
                and self._refresh_thread_id == threading.get_ident()
            )
            if not owns_flight:
                if self._refresh_in_flight:
                    return None
                self._refresh_in_flight = True
                self._refresh_thread_id = threading.get_ident()
            if self._in_cooldown_locked(now_mono, force):
                if not owns_flight:
                    self._refresh_in_flight = False
                    self._refresh_thread_id = None
                return None
            self._last_download_attempt = now_mono

        threshold = MIN_EPG_BYTES if min_bytes is None else int(min_bytes)
        ctx = ssl_context if ssl_context is not None else create_verified_ssl_context()

        # Intento opcional contra el mirror LAN (solo si está configurado y el
        # circuit-breaker no está en cooldown). Ante cualquier fallo se activa
        # el cooldown y se reintenta en esta misma llamada contra la fuente
        # HTTPS/Gist original.
        try:
            mirror_url = build_lan_mirror_url(source_url)
        except Exception:
            mirror_url = None
        try:
            if mirror_url is not None:
                mirrored = self._download_epg_from_url(
                    mirror_url,
                    mirror=True,
                    threshold=threshold,
                    ctx=ctx,
                    stop_event=stop_event,
                    fsync=fsync,
                )
                if mirrored is not None:
                    record_mirror_success()
                    return mirrored
                record_mirror_failure()
            return self._download_epg_from_url(
                source_url,
                mirror=False,
                threshold=threshold,
                ctx=ctx,
                stop_event=stop_event,
                fsync=fsync,
            )
        finally:
            if not owns_flight:
                with self._refresh_lock:
                    self._refresh_in_flight = False
                    self._refresh_thread_id = None

    def _download_epg_from_url(
        self,
        source_url: str,
        *,
        mirror: bool,
        threshold: int,
        ctx: Optional[ssl.SSLContext],
        stop_event: Optional[threading.Event],
        fsync: bool,
    ) -> Optional[Path]:
        """Un único intento de descarga y validación del XMLTV (mirror o HTTPS)."""
        tmp_xml: Optional[Path] = None
        tmp_gz: Optional[Path] = None
        replaced = False
        label = "mirror LAN" if mirror else "Gist"
        try:
            if stop_event is not None and stop_event.is_set():
                return None
            if not mirror and source_url.lower().startswith("http://"):
                raise ValueError("La fuente EPG debe usar HTTPS")
            profile_dir = get_addon_profile_dir()
            _cleanup_stale_epg_temps(profile_dir)
            req = urllib.request.Request(
                source_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept-Encoding": "gzip",
                },
            )
            if mirror:
                # Mirror LAN: HTTP plano, timeout acotado y sin redirects.
                response = open_lan_mirror_url(
                    source_url,
                    headers={
                        "User-Agent": USER_AGENT,
                        "Accept-Encoding": "gzip",
                    },
                    timeout=EPG_MIRROR_TIMEOUT_SECONDS,
                )
            else:
                try:
                    response = urllib.request.urlopen(req, timeout=20, context=ctx)
                except urllib.error.HTTPError:
                    raise
                except urllib.error.URLError as exc:
                    if isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
                        response = urllib.request.urlopen(
                            req, timeout=20, context=create_insecure_ssl_context()
                        )
                    else:
                        raise
                except ssl.SSLCertVerificationError:
                    response = urllib.request.urlopen(
                        req, timeout=20, context=create_insecure_ssl_context()
                    )
            with response as resp:
                headers = getattr(resp, "headers", None)
                content_encoding = ""
                if headers is not None:
                    content_encoding = str(
                        headers.get("Content-Encoding") or headers.get("content-encoding") or ""
                    ).lower()

                first_chunk, supports_chunked = self._read_stream_chunk(resp)
                if not first_chunk:
                    log_warn(f"EPG remoto descartado: payload inválido (bytes=0, min={threshold})")
                    return None

                is_gzip = first_chunk[:2] == b"\x1f\x8b" or "gzip" in content_encoding
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
                comp = (
                    None
                    if (is_gzip and first_chunk[:2] == b"\x1f\x8b" and not self.strip_remote_icons)
                    else zlib.compressobj(4, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5)
                )

                profile_dir = get_addon_profile_dir()
                profile_dir.mkdir(parents=True, exist_ok=True)
                xml_path = profile_dir / "epg.xml"
                gz_path = profile_dir / "epg.xml.gz"

                def _has_valid_epg(path: Path) -> bool:
                    try:
                        return path.is_file() and path.stat().st_size >= threshold
                    except OSError:
                        return False

                # Primer arranque limpio: no había XMLTV válido antes del reemplazo.
                had_valid_epg = _has_valid_epg(xml_path) or _has_valid_epg(gz_path)

                suffix = f".tmp-{os.getpid()}-{threading.get_ident()}"
                tmp_xml = profile_dir / f".{xml_path.name}{suffix}"
                tmp_gz = profile_dir / f".{gz_path.name}{suffix}"

                total_xml_bytes = 0
                has_tv_open = False
                tail_window = b""
                pending_icons = b""
                gz_hasher = hashlib.sha256()

                def _write_clean_xml(clean_chunk: bytes, xml_fh, gz_fh) -> None:
                    nonlocal total_xml_bytes, has_tv_open, tail_window
                    if not clean_chunk:
                        return
                    # Evaluar de forma acotada (sin retener más que una ventana pequeña)
                    combined = tail_window + clean_chunk
                    if not has_tv_open and b"<tv" in combined:
                        has_tv_open = True
                    tail_window = combined[-512:]
                    total_xml_bytes += len(clean_chunk)
                    xml_fh.write(clean_chunk)
                    if comp is not None:
                        gz_out = comp.compress(clean_chunk)
                        if gz_out:
                            gz_hasher.update(gz_out)
                            gz_fh.write(gz_out)

                def _emit_xml_chunk(xml_chunk: bytes, xml_fh, gz_fh) -> None:
                    nonlocal pending_icons
                    if not xml_chunk:
                        return
                    if self.strip_remote_icons:
                        xml_chunk, pending_icons = strip_remote_epg_icons(xml_chunk, pending_icons)
                    _write_clean_xml(xml_chunk, xml_fh, gz_fh)

                with open(tmp_xml, "wb", buffering=EPG_DOWNLOAD_CHUNK_SIZE) as xml_fh, open(
                    tmp_gz, "wb", buffering=EPG_DOWNLOAD_CHUNK_SIZE
                ) as gz_fh:
                    chunk = first_chunk
                    while chunk:
                        if stop_event is not None and stop_event.is_set():
                            return None
                        if comp is None:
                            gz_hasher.update(chunk)
                            gz_fh.write(chunk)
                        if decomp is not None:
                            out_chunk = decomp.decompress(chunk, EPG_DOWNLOAD_CHUNK_SIZE)
                            _emit_xml_chunk(out_chunk, xml_fh, gz_fh)
                            while decomp.unconsumed_tail:
                                out_chunk = decomp.decompress(
                                    decomp.unconsumed_tail, EPG_DOWNLOAD_CHUNK_SIZE
                                )
                                _emit_xml_chunk(out_chunk, xml_fh, gz_fh)
                                if not out_chunk:
                                    break
                        else:
                            _emit_xml_chunk(chunk, xml_fh, gz_fh)
                        if not supports_chunked:
                            break
                        chunk = resp.read(EPG_DOWNLOAD_CHUNK_SIZE)

                    if decomp is not None:
                        while True:
                            flushed = decomp.flush(EPG_DOWNLOAD_CHUNK_SIZE)
                            if not flushed:
                                break
                            _emit_xml_chunk(flushed, xml_fh, gz_fh)
                        if not decomp.eof:
                            raise ValueError("Stream gzip incompleto o corrupto")

                    if self.strip_remote_icons and pending_icons:
                        flushed_icons = flush_remote_epg_icons(pending_icons)
                        pending_icons = b""
                        _write_clean_xml(flushed_icons, xml_fh, gz_fh)

                    has_tv_close = b"</tv>" in tail_window
                    if total_xml_bytes <= threshold or not has_tv_open or not has_tv_close:
                        log_warn(
                            f"EPG remoto descartado: payload inválido (bytes={total_xml_bytes}, min={threshold})"
                        )
                        return None

                    if comp is not None:
                        gz_tail = comp.flush()
                        if gz_tail:
                            gz_hasher.update(gz_tail)
                            gz_fh.write(gz_tail)
                    xml_fh.flush()
                    gz_fh.flush()
                    if fsync:
                        try:
                            os.fsync(xml_fh.fileno())
                            os.fsync(gz_fh.fileno())
                        except OSError:
                            pass

                atomic_replace_file(tmp_xml, xml_path)
                tmp_xml = None
                atomic_replace_file(tmp_gz, gz_path)
                tmp_gz = None
                update_epg_snapshot_meta(
                    str(profile_dir),
                    etag_epg=f'"{gz_hasher.hexdigest()[:32]}"',
                    saved_at=time.time(),
                    fsync=False,
                )
                replaced = True

            with self._cache_lock:
                self._cached_xml = None
                self._cached_gz = None
                self._synthetic_hour_bucket = None
                self._synthetic_xml = None
                self._synthetic_gz = None
                self._synthetic_mtime = 0.0
                self._disk_path = None
                self._disk_is_gz = None
                self._disk_mtime = 0.0
                self._disk_size = 0
                self._last_generated = 0.0
                self._etag = ""

            if not had_valid_epg:
                # Primer EPG real del arranque: una única recarga suave de PVR
                # para que deje de usar el XMLTV sintético mínimo.
                self._notify_first_epg_ready()

            log_info(f"EPG remoto descargado desde {label} ({total_xml_bytes} bytes)")
            return xml_path
        except Exception as exc:
            log_warn(f"Error descargando EPG remoto de respaldo ({label}): {exc}")
            return None
        finally:
            for tmp_file in (tmp_xml, tmp_gz):
                if tmp_file is not None:
                    try:
                        if tmp_file.exists():
                            tmp_file.unlink()
                    except OSError:
                        pass
            if replaced:
                gc.collect()

    def _schedule_epg_refresh(
        self, force: bool = False, stop_event: Optional[threading.Event] = None
    ) -> bool:
        """Programa como máximo una descarga en segundo plano concurrente (single-flight)."""
        if not self.epg_source and not REMOTE_EPG_FALLBACK_URL:
            return False
        now_mono = time.monotonic()
        with self._refresh_lock:
            if self._refresh_in_flight or self._in_cooldown_locked(now_mono, force):
                return False
            self._refresh_in_flight = True
            self._refresh_thread_id = None

        def _worker() -> None:
            with self._refresh_lock:
                self._refresh_thread_id = threading.get_ident()
            try:
                try:
                    self._download_epg_fallback(force=force, stop_event=stop_event)
                except TypeError:
                    # Compatibilidad con implementaciones/mocks de la API anterior.
                    self._download_epg_fallback(force=force)
            except Exception as exc:
                log_warn(f"Error en refresco EPG en segundo plano: {exc}")
            finally:
                with self._refresh_lock:
                    self._refresh_thread_id = None
                    self._refresh_in_flight = False

        try:
            thread = threading.Thread(
                target=_worker,
                name="flow-epg-refresh",
                daemon=True,
            )
            thread.start()
            return True
        except Exception as exc:
            with self._refresh_lock:
                self._refresh_thread_id = None
                self._refresh_in_flight = False
            log_warn(f"No se pudo iniciar hilo de refresco EPG: {exc}")
            return False

    @staticmethod
    def _format_disk_etag(mtime: float, size: int, compressed: bool, is_gz: bool) -> str:
        base = f"{int(mtime):x}-{size:x}"
        if compressed != is_gz:
            suffix = "gz" if compressed else "xml"
            return f'"{base}-{suffix}"'
        return f'"{base}"'

    def _clear_disk_meta_locked(self) -> None:
        self._disk_path = None
        self._disk_is_gz = None
        self._disk_mtime = 0.0
        self._disk_size = 0
        self._etag = ""

    def _clear_synthetic_cache_locked(self) -> None:
        self._synthetic_hour_bucket = None
        self._synthetic_xml = None
        self._synthetic_gz = None
        self._synthetic_mtime = 0.0

    def _update_disk_meta_locked(self, ext_path: Path, st: os.stat_result) -> bool:
        """Actualiza metadatos de archivo externo sin retener buffers pesados en RAM."""
        is_gz = ext_path.name.endswith(".gz")
        self._cached_xml = None
        self._cached_gz = None
        self._clear_synthetic_cache_locked()
        self._disk_path = ext_path
        self._disk_is_gz = is_gz
        self._disk_mtime = st.st_mtime
        self._disk_size = st.st_size
        self._last_generated = st.st_mtime
        self._etag = f'"{int(st.st_mtime):x}-{st.st_size:x}"'
        return is_gz

    def _build_synthetic_epg_locked(self, now: float, compressed: bool) -> Tuple[bytes, str, float]:
        """Genera y cachea el EPG sintético Flow por ventana horaria de 1 h."""
        self._clear_disk_meta_locked()
        self._cached_xml = None
        self._cached_gz = None

        hour_bucket = int(now // 3600)
        if self._synthetic_hour_bucket != hour_bucket or self._synthetic_xml is None:
            self._synthetic_xml = self._generate_xmltv(now).encode("utf-8")
            self._synthetic_gz = None
            self._synthetic_hour_bucket = hour_bucket
            self._synthetic_mtime = float(hour_bucket * 3600)

        if compressed:
            if self._synthetic_gz is None:
                self._synthetic_gz = gzip.compress(self._synthetic_xml, compresslevel=4)
            payload = self._synthetic_gz
            suffix = "gz"
        else:
            payload = self._synthetic_xml
            suffix = "xml"

        self._last_generated = self._synthetic_mtime
        self._etag = f'"syn-{hour_bucket:x}-{len(payload):x}-{suffix}"'
        return payload, self._etag, self._synthetic_mtime

    @staticmethod
    def _stream_has_remote_icons(path: Path, is_gz: bool) -> bool:
        """Escanea en streaming (64 KiB) si el archivo EPG contiene ``<icon ...`` y ``http``."""
        has_icon = False
        has_http = False
        tail = b""
        opener = gzip.open if is_gz else open
        try:
            with opener(path, "rb") as fh:
                while True:
                    chunk = fh.read(EPG_SANITIZE_CHUNK_SIZE)
                    if not chunk:
                        break
                    window = (tail + chunk).lower()
                    if not has_icon and b"<icon " in window:
                        has_icon = True
                    if not has_http and b"http" in window:
                        has_http = True
                    if has_icon and has_http:
                        return True
                    tail = window[-256:]
        except OSError:
            return False
        return False

    def sanitize_existing_epg_files(self) -> bool:
        """
        Reescribe en streaming ``epg.xml`` y ``epg.xml.gz`` si contienen etiquetas
        ``<icon>`` remotas, usando reemplazo atómico e invalidando caché en RAM.
        """
        if not self.strip_remote_icons:
            return False

        profile_dir = get_addon_profile_dir()
        xml_path = profile_dir / "epg.xml"
        gz_path = profile_dir / "epg.xml.gz"

        with self._refresh_lock:
            owns_flight = (
                self._refresh_in_flight
                and self._refresh_thread_id == threading.get_ident()
            )
            if not owns_flight:
                if self._refresh_in_flight:
                    return False
                self._refresh_in_flight = True
                self._refresh_thread_id = threading.get_ident()

        tmp_xml: Optional[Path] = None
        tmp_gz: Optional[Path] = None
        try:
            xml_ok = xml_path.is_file() and xml_path.stat().st_size > 0
            gz_ok = gz_path.is_file() and gz_path.stat().st_size > 0
            if not xml_ok and not gz_ok:
                return False

            needs_sanitize = (xml_ok and self._stream_has_remote_icons(xml_path, False)) or (
                gz_ok and self._stream_has_remote_icons(gz_path, True)
            )
            if not needs_sanitize:
                return False

            if xml_ok and gz_ok:
                src_is_gz = gz_path.stat().st_mtime >= xml_path.stat().st_mtime - EPG_GZ_PREFER_LAG_SECONDS
                src_path = gz_path if src_is_gz else xml_path
            elif xml_ok:
                src_path, src_is_gz = xml_path, False
            else:
                src_path, src_is_gz = gz_path, True

            suffix = f".tmp-{os.getpid()}-{threading.get_ident()}"
            tmp_xml = profile_dir / f".{xml_path.name}{suffix}"
            tmp_gz = profile_dir / f".{gz_path.name}{suffix}"
            opener = gzip.open if src_is_gz else open
            comp = zlib.compressobj(4, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5)
            pending_icons = b""
            gz_hasher = hashlib.sha256()

            with opener(src_path, "rb") as src_fh, open(
                tmp_xml, "wb", buffering=EPG_SANITIZE_CHUNK_SIZE
            ) as xml_fh, open(tmp_gz, "wb", buffering=EPG_SANITIZE_CHUNK_SIZE) as gz_fh:
                while True:
                    chunk = src_fh.read(EPG_SANITIZE_CHUNK_SIZE)
                    if not chunk:
                        break
                    clean, pending_icons = strip_remote_epg_icons(chunk, pending_icons)
                    if clean:
                        xml_fh.write(clean)
                        gz_out = comp.compress(clean)
                        if gz_out:
                            gz_hasher.update(gz_out)
                            gz_fh.write(gz_out)

                if pending_icons:
                    tail = flush_remote_epg_icons(pending_icons)
                    if tail:
                        xml_fh.write(tail)
                        gz_out = comp.compress(tail)
                        if gz_out:
                            gz_hasher.update(gz_out)
                            gz_fh.write(gz_out)

                gz_tail = comp.flush()
                if gz_tail:
                    gz_hasher.update(gz_tail)
                    gz_fh.write(gz_tail)
                xml_fh.flush()
                gz_fh.flush()
                try:
                    os.fsync(xml_fh.fileno())
                    os.fsync(gz_fh.fileno())
                except OSError:
                    pass

            atomic_replace_file(tmp_xml, xml_path)
            tmp_xml = None
            atomic_replace_file(tmp_gz, gz_path)
            tmp_gz = None
            update_epg_snapshot_meta(
                str(profile_dir),
                etag_epg=f'"{gz_hasher.hexdigest()[:32]}"',
                saved_at=time.time(),
                fsync=False,
            )
        except Exception as exc:
            log_warn(f"Error sanitizando EPG existente en disco: {exc}")
            return False
        finally:
            for tmp_file in (tmp_xml, tmp_gz):
                if tmp_file is not None:
                    try:
                        if tmp_file.exists():
                            tmp_file.unlink()
                    except OSError:
                        pass
            if not owns_flight:
                with self._refresh_lock:
                    self._refresh_in_flight = False
                    self._refresh_thread_id = None

        with self._cache_lock:
            self._cached_xml = None
            self._cached_gz = None
            self._clear_synthetic_cache_locked()
            self._clear_disk_meta_locked()
            self._last_generated = 0.0

        log_info("EPG en disco sanitizado: etiquetas <icon> remotas eliminadas")
        return True

    def _maybe_sanitize_existing_epg_once(self) -> None:
        if not self.strip_remote_icons or self._sanitized_checked:
            return
        with self._refresh_lock:
            if self._sanitized_checked:
                return
            self._sanitized_checked = True
        self.sanitize_existing_epg_files()

    def schedule_sanitize_background(self) -> bool:
        """Dispara sanitización de EPG en disco en hilo daemon (nunca bloquea workers HTTP)."""
        if not self.strip_remote_icons or self._sanitized_checked:
            return False
        with self._refresh_lock:
            if self._sanitized_checked or self._refresh_in_flight:
                return False
            self._refresh_in_flight = True
            self._refresh_thread_id = None

        def _worker() -> None:
            with self._refresh_lock:
                self._refresh_thread_id = threading.get_ident()
            try:
                self._maybe_sanitize_existing_epg_once()
            except Exception as exc:  # noqa: BLE001
                log_warn(f"Error sanitizando EPG en segundo plano: {exc}")
            finally:
                with self._refresh_lock:
                    self._refresh_thread_id = None
                    self._refresh_in_flight = False

        try:
            threading.Thread(
                target=_worker,
                name="flow-epg-sanitize",
                daemon=True,
            ).start()
            return True
        except Exception:
            with self._refresh_lock:
                self._refresh_thread_id = None
                self._refresh_in_flight = False
            return False

    def get_epg_stream(
        self,
        compressed: bool = False,
        stop_event: Optional[threading.Event] = None,
        background_sanitize: bool = False,
    ) -> Tuple[Optional[Path], Optional[bytes], str, float, bool]:
        """
        Resuelve el origen del EPG para streaming HTTP sin retener archivos externos en RAM.

        Retorna (ext_path, data_or_none, etag, mtime, source_is_gz):
          - Si existe EPG externo en disco: (ext_path, None, etag, mtime, disk_is_gz)
          - Si se usa EPG sintético pequeño (~55 KB): (None, bytes, etag, mtime, compressed)
        """
        if not self.enabled:
            return None, None, '"disabled"', 0.0, compressed
        if stop_event is not None and stop_event.is_set():
            return None, b"", '"stopped"', 0.0, compressed
        if background_sanitize:
            self.schedule_sanitize_background()
        else:
            self._maybe_sanitize_existing_epg_once()
        now = time.time()
        needs_refresh = False
        stale_by_mtime = False
        result: Tuple[Optional[Path], Optional[bytes], str, float, bool]

        with self._cache_lock:
            ext_path = self._find_external_epg()
            if ext_path is not None:
                try:
                    st = ext_path.stat()
                    is_gz = self._update_disk_meta_locked(ext_path, st)
                    stale_by_mtime = (now - st.st_mtime) > EPG_MAX_AGE_SECONDS
                    etag = self._format_disk_etag(st.st_mtime, st.st_size, compressed, is_gz)
                    result = (ext_path, None, etag, st.st_mtime, is_gz)
                except Exception as exc:
                    log_warn(f"Error consultando EPG de disco {ext_path}: {exc}")
                    self._clear_disk_meta_locked()
                    payload, etag, mtime = self._build_synthetic_epg_locked(now, compressed)
                    needs_refresh = True
                    result = (None, payload, etag, mtime, compressed)
            else:
                payload, etag, mtime = self._build_synthetic_epg_locked(now, compressed)
                needs_refresh = True
                result = (None, payload, etag, mtime, compressed)

        if stale_by_mtime:
            # Lectura liviana de prewarm_meta.json fuera de _cache_lock (jamás leer/hashear epg.xml.gz).
            meta_saved_at = get_epg_saved_at(str(get_addon_profile_dir()))
            if not meta_saved_at or (now - meta_saved_at) > EPG_MAX_AGE_SECONDS:
                needs_refresh = True

        if needs_refresh:
            self._schedule_epg_refresh(force=False, stop_event=stop_event)

        return result

    def get_epg_data(self, compressed: bool = False) -> Tuple[bytes, str, float]:
        """
        API compatible: devuelve (bytes_data, etag, mtime) sin retener
        _cached_xml ni _cached_gz en RAM para archivos externos.
        """
        if not self.enabled:
            return b"", '"disabled"', 0.0
        self._maybe_sanitize_existing_epg_once()
        now = time.time()
        needs_refresh = False
        result: Optional[Tuple[bytes, str, float]] = None

        with self._cache_lock:
            ext_path = self._find_external_epg()
            if ext_path is not None:
                try:
                    st = ext_path.stat()
                    is_gz = self._update_disk_meta_locked(ext_path, st)
                    needs_refresh = (now - st.st_mtime) > EPG_MAX_AGE_SECONDS
                    etag = self._format_disk_etag(st.st_mtime, st.st_size, compressed, is_gz)

                    if is_gz and compressed:
                        data = ext_path.read_bytes()
                    elif is_gz and not compressed:
                        with gzip.open(ext_path, "rb") as gz_f:
                            data = gz_f.read()
                    elif not is_gz and not compressed:
                        raw = ext_path.read_bytes()
                        data = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
                    else:
                        raw = ext_path.read_bytes()
                        data = raw if raw[:2] == b"\x1f\x8b" else gzip.compress(raw, compresslevel=4)

                    result = (data, etag, st.st_mtime)
                except Exception as exc:
                    log_warn(f"Error leyendo EPG de disco {ext_path}: {exc}")
                    self._clear_disk_meta_locked()

            if result is None:
                result = self._build_synthetic_epg_locked(now, compressed)
                needs_refresh = True

        if needs_refresh:
            self._schedule_epg_refresh(force=False)

        return result

    def _generate_xmltv(self, now_ts: Optional[float] = None) -> str:
        """Genera un XMLTV 1.0 válido con los canales Flow."""
        channels = {}
        if self._channels_file.is_file():
            try:
                with open(self._channels_file, "r", encoding="utf-8") as f:
                    channels = json.load(f)
            except Exception:
                pass

        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE tv SYSTEM "xmltv.dtd">',
            '<tv generator-info-name="service.iptv.flowproxy" source-info-name="Telecom Flow">',
        ]

        now_utc = (
            datetime.datetime.fromtimestamp(float(now_ts), tz=timezone.utc)
            if now_ts is not None
            else datetime.datetime.now(timezone.utc)
        )
        start_dt = now_utc.replace(minute=0, second=0, microsecond=0)
        end_dt = start_dt + datetime.timedelta(hours=24)

        start_str = start_dt.strftime("%Y%m%d%H%M%S +0000")
        end_str = end_dt.strftime("%Y%m%d%H%M%S +0000")

        # Canales y programación sintética para match PVR
        for slug, meta in channels.items():
            name = meta.get("name") or slug.replace("-", " ").title()
            ch_num = meta.get("number", "")
            ch_id = meta.get("channel_id") or slug

            lines.append(f'  <channel id="{html.escape(ch_id)}">')
            lines.append(f'    <display-name>{html.escape(name)}</display-name>')
            lines.append(f'    <display-name>{html.escape(slug)}</display-name>')
            if ch_num:
                lines.append(f'    <display-name>{ch_num}</display-name>')
            lines.append('  </channel>')

            # Entrada genérica de programación
            lines.append(f'  <programme start="{start_str}" stop="{end_str}" channel="{html.escape(ch_id)}">')
            lines.append(f'    <title lang="es">{html.escape(name)} - Transmisión en Vivo</title>')
            lines.append('    <desc lang="es">Programación en vivo de Telecom Flow Argentina.</desc>')
            lines.append('  </programme>')

        lines.append('</tv>')
        return "\n".join(lines)


_epg_provider: Optional[FlowEPGProvider] = None
_epg_lock = threading.Lock()


def get_epg_provider() -> FlowEPGProvider:
    global _epg_provider
    with _epg_lock:
        if _epg_provider is None:
            _epg_provider = FlowEPGProvider()
        return _epg_provider
