"""
Catálogo Disney+ (Explore API v1.20) para FlowProxy v1.6.0.

Contrato de rendimiento i96d11:
  * Sin I/O de red ni hilos al importar/instanciar.
  * ``get_bindings(allow_stale=True)`` sólo lee disco (stat + json, < 2 ms) y, si el TTL
    venció, lanza como máximo UN hilo daemon single-flight (nunca si hay reproducción).
  * BoundedSemaphore(2) (compartido con session.py) en llamadas upstream.
  * disney_bindings.json se reescribe sólo si cambió el SHA-256 canónico.
  * NUNCA se loguean tokens.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
import urllib.parse

from ..utils import HttpKeepAlivePool, get_addon_profile_dir, normalize_iso_timestamp
from .session import (
    UPSTREAM_SEMAPHORE,
    DisneySessionManager,
    AuthState,
    new_disney_http_pool,
)

logger = logging.getLogger("flowproxy_disney_catalog")

BINDINGS_FILENAME = "disney_bindings.json"
EXPLORE_BASE = "https://disney.api.edge.bamgrid.com/explore/v1.20/set/"
MAX_PAGES = 8
PAGE_LIMIT = 50
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_TTL_SECONDS = 600.0
PLAYING_STALE_REFRESH_SECONDS = 900.0
MIN_TTL_MINUTES = 5
MAX_TTL_MINUTES = 60
_ACQUIRE_TIMEOUT = 15.0
_MAX_ACTION_DEPTH = 8

EXPLORE_SETS: Tuple[Dict[str, str], ...] = (
    {
        "id": "0dc02d86-bc33-450c-8240-93f3a8dda292",
        "name": "Disney+ Highlights & Live",
        "category": "Eventos",
    },
    {
        "id": "13f4892d-23ec-4ad4-8550-032118c25151",
        "name": "ESPN Canales Lineales",
        "category": "Señales ESPN",
    },
)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def iter_playback_actions(actions: Any, depth: int = 0) -> Iterator[Dict[str, Any]]:
    """Recorre acciones anidadas modal -> playback (profundidad acotada)."""
    if depth > _MAX_ACTION_DEPTH or not isinstance(actions, list):
        return
    for action in actions:
        if not isinstance(action, dict):
            continue
        kind = action.get("type")
        if kind == "playback" and action.get("resourceId"):
            yield action
        elif kind == "modal":
            yield from iter_playback_actions(action.get("actions"), depth + 1)


def parse_explore_set(set_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normaliza una respuesta de set Explore a registros reproducibles."""
    data = set_data.get("data")
    set_obj = (data.get("set") if isinstance(data, dict) else None) or {}
    items = set_obj.get("items") if isinstance(set_obj, dict) else None
    results: List[Dict[str, Any]] = []
    if not isinstance(items, list):
        return results

    for item in items:
        if not isinstance(item, dict):
            continue
        vis = item.get("visuals") if isinstance(item.get("visuals"), dict) else {}
        title = vis.get("title") or vis.get("displayText") or "Evento Disney+"

        meta = vis.get("metastringParts") if isinstance(vis.get("metastringParts"), dict) else {}
        league_obj = meta.get("sportsLeague")
        league = (
            str(league_obj.get("name")).strip()
            if isinstance(league_obj, dict) and league_obj.get("name")
            else None
        )
        desc_obj = vis.get("description") if isinstance(vis.get("description"), dict) else {}
        raw_desc = desc_obj.get("full") or desc_obj.get("medium") or desc_obj.get("brief")
        description = raw_desc.strip() if isinstance(raw_desc, str) and raw_desc.strip() else None

        badging = vis.get("badging") if isinstance(vis.get("badging"), dict) else {}
        airing = badging.get("airingEventState") if isinstance(badging.get("airingEventState"), dict) else {}
        timeline = airing.get("timeline") if isinstance(airing.get("timeline"), dict) else {}

        play_actions = list(iter_playback_actions(item.get("actions")))
        if not play_actions:
            continue
        action = play_actions[0]
        resource_id = str(action.get("resourceId"))
        content_type = action.get("contentType") or "live"
        avail_id = action.get("availId")

        media_id = channel_id = None
        try:
            pad = -len(resource_id) % 4
            desc_json = json.loads(base64.b64decode(resource_id + "=" * pad).decode("utf-8"))
            if isinstance(desc_json, dict):
                media_id = desc_json.get("mediaId")
                channel_id = desc_json.get("channelId")
        except Exception:
            pass

        if content_type == "linear":
            from .contract import DISNEY_LINEAR_NAMES

            stable_ref = channel_id or avail_id or "linear"
            binding = f"disney-linear-{stable_ref}"
            linear_name = DISNEY_LINEAR_NAMES.get(str(stable_ref))
            program_title = title if (linear_name and title != linear_name) else None
            if linear_name:
                title = f"{linear_name} (DISNEY+)"
        else:
            stable_ref = media_id or avail_id or "event"
            binding = f"disney-live-{stable_ref}"
            program_title = None

        entry_doc: Dict[str, Any] = {
            "binding": binding,
            "title": title,
            "internal_title": action.get("internalTitle"),
            "league": league,
            "description": description,
            "prompt": vis.get("prompt") if isinstance(vis.get("prompt"), str) else None,
            "content_type": content_type,
            "state": airing.get("state") or ("live" if content_type == "linear" else "scheduled"),
            "start_time": timeline.get("startTime"),
            "end_time": timeline.get("endTime"),
            "resource_id": resource_id,
            "resource_ref": stable_ref,
            "media_id": media_id,
            "channel_id": channel_id,
            "avail_id": avail_id,
        }
        if program_title:
            entry_doc["program_title"] = program_title
        results.append(entry_doc)
    return results


def _parse_iso(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.datetime.fromisoformat(normalize_iso_timestamp(value))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def canonical_hash(bindings: Dict[str, Dict[str, Any]]) -> str:
    """SHA-256 de la representación JSON canónica (ordenada, sin espacios)."""
    blob = json.dumps(bindings, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Cliente
# ---------------------------------------------------------------------------
class DisneyCatalogClient:
    def __init__(
        self,
        session: DisneySessionManager,
        pool: Optional[HttpKeepAlivePool] = None,
        cache_path: Optional[Path] = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        is_playing: Optional[Callable[[], bool]] = None,
        on_refreshed: Optional[Callable[[], None]] = None,
        explore_sets: Tuple[Dict[str, str], ...] = EXPLORE_SETS,
        is_playing_fn: Optional[Callable[[], bool]] = None,
    ) -> None:
        self._session = session
        self._pool = pool
        self._owns_pool = pool is None
        self._pool_lock = threading.Lock()
        self._cache_path = cache_path
        self._ttl = float(ttl_seconds)
        self._is_playing_fn = is_playing if is_playing is not None else is_playing_fn
        self._on_refreshed = on_refreshed
        self._sets = explore_sets

        self._lock = threading.Lock()  # estado en memoria
        self._refresh_lock = threading.Lock()  # single-flight (síncrono y background)
        self._bg_thread: Optional[threading.Thread] = None
        self._bindings: Dict[str, Dict[str, Any]] = {}
        self._disk_sig: Optional[Tuple[int, int]] = None
        self._version = ""
        self._checked_at: float = 0.0  # epoch del último chequeo upstream exitoso
        self._last_error: str = ""
        self._retry_after: float = 0.0  # monotonic; backoff tras fallo

    # -- configuración --------------------------------------------------
    def set_ttl_minutes(self, minutes: Any) -> None:
        try:
            m = int(minutes)
        except (TypeError, ValueError):
            m = int(DEFAULT_TTL_SECONDS // 60)
        self._ttl = float(max(MIN_TTL_MINUTES, min(MAX_TTL_MINUTES, m)) * 60)

    def set_on_refreshed(self, cb: Optional[Callable[[], None]]) -> None:
        self._on_refreshed = cb

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

    @property
    def version(self) -> str:
        """Prefijo del SHA-256 actual (para cache_key del M3U)."""
        with self._lock:
            return self._version

    @property
    def cache_path(self) -> Path:
        if self._cache_path is None:
            self._cache_path = get_addon_profile_dir() / BINDINGS_FILENAME
        return self._cache_path

    # -- reproducción ---------------------------------------------------
    def _is_playing(self) -> bool:
        """Consulta estado de reproducción únicamente vía callable inyectado (cero xbmc.Player en workers)."""
        fn = self._is_playing_fn
        if fn is not None:
            try:
                return bool(fn())
            except Exception:
                return False
        return False

    # -- lectura de disco (rápida) -------------------------------------
    def _load_disk_locked(self) -> None:
        path = self.cache_path
        try:
            st = path.stat()
        except OSError:
            return
        sig = (st.st_mtime_ns, st.st_size)
        if sig == self._disk_sig:
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            self._disk_sig = sig
            return
        raw = doc.get("bindings") if isinstance(doc, dict) else None
        if raw is None and isinstance(doc, dict):
            legacy = {
                str(k): v
                for k, v in doc.items()
                if isinstance(k, str)
                and (k.startswith("disney-linear-") or k.startswith("disney-live-"))
                and isinstance(v, dict)
            }
            if legacy:
                raw = legacy
        if isinstance(raw, dict):
            normalized: Dict[str, Dict[str, Any]] = {}
            for k, v in raw.items():
                if not isinstance(v, dict):
                    continue
                key = str(k)
                entry = dict(v)
                entry.setdefault("binding", key)
                if not entry.get("content_type"):
                    entry["content_type"] = str(
                        entry.get("contentType")
                        or ("linear" if key.startswith("disney-linear-") else "live")
                    )
                if not entry.get("resource_id") and entry.get("resourceId"):
                    entry["resource_id"] = str(entry["resourceId"])
                normalized[key] = entry
            self._bindings = normalized
            self._version = (
                str(doc.get("sha256") or "")[:12] or canonical_hash(self._bindings)[:12]
            )
            self._checked_at = max(self._checked_at, st.st_mtime)
        self._disk_sig = sig

    def _age_locked(self) -> float:
        """Edad del snapshot en segundos (inf si no hay datos)."""
        if self._checked_at:
            return max(0.0, time.time() - self._checked_at)
        try:
            return max(0.0, time.time() - self.cache_path.stat().st_mtime)
        except OSError:
            return float("inf")

    # -- API pública ----------------------------------------------------
    def get_bindings(self, allow_stale: bool = True) -> Dict[str, Dict[str, Any]]:
        """Bindings locales. Con ``allow_stale`` nunca bloquea en red."""
        with self._lock:
            self._load_disk_locked()
            snapshot = dict(self._bindings)
            age = self._age_locked()
        if age > self._ttl:
            if allow_stale:
                self._maybe_start_background_refresh()
            else:
                self.refresh(force=False)
                with self._lock:
                    snapshot = dict(self._bindings)
        return snapshot

    def refresh(self, force: bool = True) -> bool:
        """Refresco síncrono single-flight (p. ej. /sync). ``True`` si actualizó el catálogo."""
        if not self._session.is_configured():
            return False
        if not self._refresh_lock.acquire(blocking=False):
            # Otro refresco en curso: esperar a que termine y reutilizar su resultado.
            if self._refresh_lock.acquire(timeout=_ACQUIRE_TIMEOUT):
                self._refresh_lock.release()
            return False
        try:
            if not force:
                with self._lock:
                    if self._age_locked() <= self._ttl:
                        return False
            return self._do_refresh(abort_if_playing=False)
        finally:
            self._refresh_lock.release()

    def maybe_refresh_for_poll(self) -> bool:
        """Dispara refresco single-flight en background según edad e isPlaying().

        En reposo refresca al superar ``_ttl``; durante reproducción activa sólo
        refresca si la caché supera ``max(_ttl, PLAYING_STALE_REFRESH_SECONDS)``.
        """
        with self._lock:
            self._load_disk_locked()
            age = self._age_locked()
        playing = self._is_playing()
        playing_refresh = PLAYING_STALE_REFRESH_SECONDS
        try:
            import xbmcaddon  # type: ignore[import-not-found]
            raw = xbmcaddon.Addon("service.iptv.flowproxy").getSetting("disney_playing_refresh_sec")
            if str(raw or "").strip():
                playing_refresh = max(300.0, min(3600.0, float(raw)))
        except Exception:
            pass
        threshold = max(self._ttl, playing_refresh) if playing else self._ttl
        if age <= threshold:
            return False
        return self._maybe_start_background_refresh(allow_while_playing=playing)

    def _maybe_start_background_refresh(self, allow_while_playing: bool = False) -> bool:
        if not allow_while_playing and self._is_playing():  # modo Cine anti-jank
            return False
        if time.monotonic() < self._retry_after:
            return False
        if not self._session.is_configured():
            return False
        if self._session.get_state() == AuthState.REAUTH_REQUIRED:
            return False
        if not self._refresh_lock.acquire(blocking=False):
            return False
        try:
            with self._lock:
                t = self._bg_thread
                if t is not None and t.is_alive():
                    self._refresh_lock.release()
                    return False
                thread = threading.Thread(
                    target=self._background_run,
                    args=(allow_while_playing,),
                    name="disney-catalog-refresh",
                    daemon=True,
                )
                self._bg_thread = thread
        except Exception:
            self._refresh_lock.release()
            raise
        try:
            thread.start()
        except Exception:
            self._refresh_lock.release()
            with self._lock:
                self._bg_thread = None
            return False
        return True

    def _background_run(self, allow_while_playing: bool = False) -> None:
        # Se hereda _refresh_lock adquirido por quien lanzó el hilo.
        try:
            if allow_while_playing or not self._is_playing():
                ok_state = self._do_refresh(abort_if_playing=not allow_while_playing)
                with self._lock:
                    if not self._checked_at or self._last_error:
                        self._retry_after = time.monotonic() + 60.0
                    del ok_state
        except Exception as exc:  # noqa: BLE001
            logger.warning("Disney catálogo: refresh en background falló (%s)", type(exc).__name__)
            self._retry_after = time.monotonic() + 60.0
        finally:
            self._refresh_lock.release()

    # -- refresco -------------------------------------------------------
    def _get_pool(self) -> HttpKeepAlivePool:
        if self._pool is None:
            with self._pool_lock:
                if self._pool is None:
                    self._pool = new_disney_http_pool()
        return self._pool

    def _fetch_page(self, url: str, token: str) -> Tuple[int, Optional[Dict[str, Any]]]:
        from .contract import ChromeWebContract

        headers = ChromeWebContract.build_explore_headers(token)
        if not UPSTREAM_SEMAPHORE.acquire(timeout=_ACQUIRE_TIMEOUT):
            raise TimeoutError("Upstream Disney saturado")
        try:
            resp = self._get_pool().request(
                "GET", url, headers=headers, timeout=10.0, max_bytes=MAX_RESPONSE_BYTES
            )
        finally:
            UPSTREAM_SEMAPHORE.release()
        if resp.status != 200:
            return int(resp.status), None
        if len(resp.body) >= MAX_RESPONSE_BYTES:
            return 502, None
        try:
            doc = json.loads(resp.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return 502, None
        return 200, doc if isinstance(doc, dict) else None

    @staticmethod
    def _next_page_query(cursor: str) -> Dict[str, Any]:
        try:
            pad = "=" * (-len(cursor) % 4)
            decoded = json.loads(base64.b64decode(cursor + pad).decode("utf-8"))
            if isinstance(decoded, dict) and isinstance(decoded.get("offset"), int):
                return {"offset": decoded["offset"], "limit": PAGE_LIMIT}
        except Exception:
            pass
        return {"cursor": cursor}

    def _fetch_set(
        self, set_info: Dict[str, str], snap_holder: List[Any], abort_if_playing: bool
    ) -> Optional[List[Dict[str, Any]]]:
        """Recorre un set (max MAX_PAGES, anti-loop). ``None`` si falló/abortó."""
        base_url = EXPLORE_BASE + set_info["id"]
        cursor: Optional[str] = None
        seen: set = set()
        out: List[Dict[str, Any]] = []
        retried_401 = False
        for _ in range(MAX_PAGES):
            if abort_if_playing and self._is_playing():
                return None
            url = base_url
            if cursor:
                url += "?" + urllib.parse.urlencode(self._next_page_query(cursor))
            snap = snap_holder[0]
            status, doc = self._fetch_page(url, snap.token)
            if status == 401 and not retried_401:
                retried_401 = True
                try:
                    snap_holder[0] = self._session.refresh_if_generation(
                        failed_generation=snap.token_generation, timeout_seconds=15.0
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Disney Explore 401 y refresh falló (%s)", type(exc).__name__)
                    return None
                status, doc = self._fetch_page(url, snap_holder[0].token)
            if status != 200 or doc is None:
                logger.warning("Disney Explore set %s -> HTTP %s", set_info["name"], status)
                return None
            for entry in parse_explore_set(doc):
                entry["set_id"] = set_info["id"]
                entry["category"] = set_info["category"]
                out.append(entry)
            set_obj = (doc.get("data") or {}).get("set") or {}
            if not isinstance(set_obj, dict):
                break
            pag = set_obj.get("pagination")
            if isinstance(pag, dict) and pag.get("hasMore") is False:
                break
            cp = set_obj.get("cursorPagination")
            nxt = cp.get("next") if isinstance(cp, dict) else None
            if not isinstance(nxt, str) or not nxt.strip():
                break
            nxt = nxt.strip()
            if nxt in seen:
                logger.warning("Disney repitió cursor en %s; se corta", set_info["name"])
                break
            seen.add(nxt)
            cursor = nxt
        return out

    def _do_refresh(self, abort_if_playing: bool) -> bool:
        """Debe invocarse con ``_refresh_lock`` tomado."""
        snap = self._session.get_access_token_snapshot()
        if snap is None:
            self._last_error = "sin sesión válida"
            return False
        holder: List[Any] = [snap]

        with self._lock:
            self._load_disk_locked()
            previous = dict(self._bindings)

        fetched: List[Dict[str, Any]] = []
        failed_sets: set = set()
        for set_info in self._sets:
            if abort_if_playing and self._is_playing():
                logger.info("Disney: refresh abortado por reproducción activa")
                return False
            try:
                result = self._fetch_set(set_info, holder, abort_if_playing)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Disney Explore error (%s)", type(exc).__name__)
                result = None
            if result is None:
                if abort_if_playing and self._is_playing():
                    return False
                failed_sets.add(set_info["id"])
            else:
                fetched.extend(result)

        if len(failed_sets) == len(self._sets):
            self._last_error = "todos los sets fallaron"
            return False

        now = datetime.datetime.now(datetime.timezone.utc)
        merged: Dict[str, Dict[str, Any]] = {}
        for entry in fetched:
            if entry.get("content_type") != "linear":
                end = _parse_iso(entry.get("end_time"))
                if end is not None and end <= now:
                    continue
            key = str(entry.get("binding") or "")
            if not key:
                continue
            prev = merged.get(key)
            if prev is None or entry.get("category") == "Señales ESPN":
                merged[key] = entry
        # Conservar lo previo de sets que no respondieron.
        for key, rec in previous.items():
            if rec.get("set_id") in failed_sets and key not in merged:
                merged[key] = rec

        merged = {k: merged[k] for k in sorted(merged)}
        digest = canonical_hash(merged)
        changed = self._write_if_changed(merged, digest)
        with self._lock:
            self._bindings = merged
            self._version = digest[:12]
            self._checked_at = time.time()
            self._last_error = "" if not failed_sets else "set parcial"
            try:
                st = self.cache_path.stat()
                self._disk_sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
        if changed and self._on_refreshed is not None:
            try:
                self._on_refreshed()
            except Exception:  # noqa: BLE001
                pass
        return changed

    def _write_if_changed(self, bindings: Dict[str, Dict[str, Any]], digest: str) -> bool:
        path = self.cache_path
        try:
            with open(path, "r", encoding="utf-8") as fh:
                old = json.load(fh)
            if isinstance(old, dict) and (
                old.get("sha256") == digest
                or (
                    isinstance(old.get("bindings"), dict)
                    and canonical_hash(old["bindings"]) == digest
                )
            ):
                return False
        except (OSError, ValueError):
            pass
        doc = {
            "version": 1,
            "sha256": digest,
            "generated_at": int(time.time()),
            "bindings": bindings,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".disney_bind_", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return True

    # -- estado ---------------------------------------------------------
    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            self._load_disk_locked()
            age = self._age_locked()
            t = self._bg_thread
            return {
                "bindings": len(self._bindings),
                "version": self._version,
                "age_seconds": None if age == float("inf") else int(age),
                "ttl_seconds": int(self._ttl),
                "refreshing": bool(t is not None and t.is_alive()),
                "last_error": self._last_error,
            }

    def close(self) -> None:
        self._is_playing_fn = None
        self._on_refreshed = None
        with self._lock:
            self._bg_thread = None
        with self._pool_lock:
            pool, self._pool = (self._pool, None) if self._owns_pool else (None, self._pool)
        if pool is not None:
            try:
                pool.close()
            except Exception:
                pass
