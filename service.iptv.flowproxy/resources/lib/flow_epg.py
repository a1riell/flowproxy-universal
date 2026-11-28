"""
Módulo EPG de Telecom Flow: Generación y servicio de XMLTV nativo Flow para Kodi.
"""

from __future__ import annotations

import gc
import datetime
from datetime import timezone
import email.utils
import gzip
import html
import json
import logging
import os
from pathlib import Path
import ssl
import threading
import time
from typing import List, Optional, Tuple
import urllib.request
import urllib.error
import zlib

from .fs_utils import atomic_replace_file
from .utils import (create_insecure_ssl_context, create_verified_ssl_context,
                    get_addon_profile_dir, get_addon_setting,
                    log_info, log_warn, validate_not_forbidden_epg)

logger = logging.getLogger("flowproxy_epg")

TZ_ARG = timezone(datetime.timedelta(hours=-3))

REMOTE_EPG_FALLBACK_URL = (
    "https://gist.githubusercontent.com/a1riell/9c1db121510fc81709f28c132afb9c81/raw/epg.xml"
)
EPG_MAX_AGE_SECONDS = 12 * 3600
EPG_RETRY_COOLDOWN_SECONDS = 120.0
EPG_GZ_PREFER_LAG_SECONDS = 60.0
EPG_DOWNLOAD_CHUNK_SIZE = 16384
MIN_EPG_BYTES = 50000
USER_AGENT = "FlowProxy/2.0 (XMLTV; compatible; stdlib)"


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

    def __init__(self):
        self.enabled = get_addon_setting("enable_epg", "true").strip().lower() not in ("false", "0", "no")
        self.epg_source = get_addon_setting("epg_source", "").strip()
        if self.epg_source:
            validate_not_forbidden_epg(self.epg_source)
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
        self._last_download_attempt: Optional[float] = None

    def _find_external_epg(self) -> Optional[Path]:
        candidates = [
            get_addon_profile_dir() / "epg.xml",
            get_addon_profile_dir() / "epg.xml.gz",
            Path.home() / ".flow_cache" / "epg.xml",
            Path.home() / ".flow_cache" / "epg.xml.gz",
        ]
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
    ) -> Optional[Path]:
        """Descarga EPG XMLTV en streaming de chunks hacia .tmp y lo reemplaza atómicamente."""
        now_mono = time.monotonic()
        with self._refresh_lock:
            if self._in_cooldown_locked(now_mono, force):
                return None
            self._last_download_attempt = now_mono

        threshold = MIN_EPG_BYTES if min_bytes is None else int(min_bytes)
        ctx = ssl_context if ssl_context is not None else create_verified_ssl_context()

        tmp_xml: Optional[Path] = None
        tmp_gz: Optional[Path] = None
        try:
            source_url = self.epg_source if self.epg_source.lower().startswith("https://") else REMOTE_EPG_FALLBACK_URL
            if source_url.lower().startswith("http://"):
                raise ValueError("La fuente EPG debe usar HTTPS")
            req = urllib.request.Request(
                source_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept-Encoding": "gzip",
                },
            )
            try:
                response = urllib.request.urlopen(req, timeout=20, context=ctx)
            except (ssl.SSLError, urllib.error.URLError):
                response = urllib.request.urlopen(req, timeout=20, context=create_insecure_ssl_context())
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
                    if (is_gzip and first_chunk[:2] == b"\x1f\x8b")
                    else zlib.compressobj(6, zlib.DEFLATED, 16 + zlib.MAX_WBITS, 5)
                )

                profile_dir = get_addon_profile_dir()
                profile_dir.mkdir(parents=True, exist_ok=True)
                xml_path = profile_dir / "epg.xml"
                gz_path = profile_dir / "epg.xml.gz"
                suffix = f".tmp-{os.getpid()}-{threading.get_ident()}"
                tmp_xml = profile_dir / f".{xml_path.name}{suffix}"
                tmp_gz = profile_dir / f".{gz_path.name}{suffix}"

                total_xml_bytes = 0
                has_tv_open = False
                tail_window = b""

                def _emit_xml_chunk(xml_chunk: bytes, xml_fh, gz_fh) -> None:
                    nonlocal total_xml_bytes, has_tv_open, tail_window
                    if not xml_chunk:
                        return
                    # Evaluar de forma acotada (sin retener más que una ventana pequeña)
                    combined = tail_window + xml_chunk
                    if not has_tv_open and b"<tv" in combined:
                        has_tv_open = True
                    tail_window = combined[-32:]
                    total_xml_bytes += len(xml_chunk)
                    xml_fh.write(xml_chunk)
                    if comp is not None:
                        gz_out = comp.compress(xml_chunk)
                        if gz_out:
                            gz_fh.write(gz_out)

                with open(tmp_xml, "wb", buffering=EPG_DOWNLOAD_CHUNK_SIZE) as xml_fh, open(
                    tmp_gz, "wb", buffering=EPG_DOWNLOAD_CHUNK_SIZE
                ) as gz_fh:
                    chunk = first_chunk
                    while chunk:
                        if comp is None:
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

                    has_tv_close = b"</tv>" in tail_window
                    if total_xml_bytes <= threshold or not has_tv_open or not has_tv_close:
                        log_warn(
                            f"EPG remoto descartado: payload inválido (bytes={total_xml_bytes}, min={threshold})"
                        )
                        return None

                    if comp is not None:
                        gz_tail = comp.flush()
                        if gz_tail:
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

            log_info(f"EPG remoto descargado desde Gist ({total_xml_bytes} bytes)")
            return xml_path
        except Exception as exc:
            log_warn(f"Error descargando EPG remoto de respaldo: {exc}")
            return None
        finally:
            for tmp_file in (tmp_xml, tmp_gz):
                if tmp_file is not None:
                    try:
                        if tmp_file.exists():
                            tmp_file.unlink()
                    except OSError:
                        pass
            gc.collect()

    def _schedule_epg_refresh(self, force: bool = False) -> bool:
        """Programa como máximo una descarga en segundo plano concurrente (single-flight)."""
        now_mono = time.monotonic()
        with self._refresh_lock:
            if self._refresh_in_flight or self._in_cooldown_locked(now_mono, force):
                return False
            self._refresh_in_flight = True

        def _worker() -> None:
            try:
                self._download_epg_fallback(force=force)
            except Exception as exc:
                log_warn(f"Error en refresco EPG en segundo plano: {exc}")
            finally:
                with self._refresh_lock:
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
                self._synthetic_gz = gzip.compress(self._synthetic_xml, compresslevel=6)
            payload = self._synthetic_gz
            suffix = "gz"
        else:
            payload = self._synthetic_xml
            suffix = "xml"

        self._last_generated = self._synthetic_mtime
        self._etag = f'"syn-{hour_bucket:x}-{len(payload):x}-{suffix}"'
        return payload, self._etag, self._synthetic_mtime

    def get_epg_stream(
        self, compressed: bool = False
    ) -> Tuple[Optional[Path], Optional[bytes], str, float, bool]:
        """
        Resuelve el origen del EPG para streaming HTTP sin retener archivos externos en RAM.

        Retorna (ext_path, data_or_none, etag, mtime, source_is_gz):
          - Si existe EPG externo en disco: (ext_path, None, etag, mtime, disk_is_gz)
          - Si se usa EPG sintético pequeño (~55 KB): (None, bytes, etag, mtime, compressed)
        """
        if not self.enabled:
            return None, None, '"disabled"', 0.0, compressed
        now = time.time()
        needs_refresh = False
        result: Tuple[Optional[Path], Optional[bytes], str, float, bool]

        with self._cache_lock:
            ext_path = self._find_external_epg()
            if ext_path is not None:
                try:
                    st = ext_path.stat()
                    is_gz = self._update_disk_meta_locked(ext_path, st)
                    needs_refresh = (now - st.st_mtime) > EPG_MAX_AGE_SECONDS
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

        if needs_refresh:
            self._schedule_epg_refresh(force=False)

        return result

    def get_epg_data(self, compressed: bool = False) -> Tuple[bytes, str, float]:
        """
        API compatible: devuelve (bytes_data, etag, mtime) sin retener
        _cached_xml ni _cached_gz en RAM para archivos externos.
        """
        if not self.enabled:
            return b"", '"disabled"', 0.0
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
                        data = raw if raw[:2] == b"\x1f\x8b" else gzip.compress(raw, compresslevel=6)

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
