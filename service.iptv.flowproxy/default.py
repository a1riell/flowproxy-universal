"""Entrypoint dual de ``service.iptv.flowproxy`` (script + plugin de video).

* Modo script (``RunScript(service.iptv.flowproxy,sync)``): dispara ``POST /sync``.
* Modo plugin de video (``plugin://service.iptv.flowproxy/``): menú nativo de
  TV en Vivo (sin PVR), asistente de configuración y diagnóstico.

Compatible con Python 3.8-3.14 y Kodi 19-21.
"""

from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

try:
    import xbmc  # type: ignore[import-not-found]
    import xbmcaddon  # type: ignore[import-not-found]
    import xbmcgui  # type: ignore[import-not-found]
    import xbmcplugin  # type: ignore[import-not-found]
    IN_KODI = True
except ImportError:  # pragma: no cover - ejecución fuera de Kodi
    xbmc = None  # type: ignore[assignment]
    xbmcaddon = None  # type: ignore[assignment]
    xbmcgui = None  # type: ignore[assignment]
    xbmcplugin = None  # type: ignore[assignment]
    IN_KODI = False

try:
    from resources.lib.i18n import L  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    def L(string_id: int, fallback: str = "") -> str:  # type: ignore[misc]
        return fallback

ADDON_ID = "service.iptv.flowproxy"
FLOW_INSTANCE_NAME = "Flow IPTV"
DEFAULT_PORT = 18080
PLUGIN_BASE = "plugin://" + ADDON_ID + "/"
HTTP_TIMEOUT = 8.0

_HANDLE = -1


# ---------------------------------------------------------------------------
# Utilidades básicas
# ---------------------------------------------------------------------------

def _log(msg: str, error: bool = False) -> None:
    if IN_KODI and xbmc is not None:
        try:
            xbmc.log("[FlowProxy default] " + str(msg),
                     xbmc.LOGERROR if error else xbmc.LOGINFO)
        except Exception:
            pass


def _addon() -> Any:
    if IN_KODI and xbmcaddon is not None:
        try:
            return xbmcaddon.Addon(ADDON_ID)
        except Exception:
            return None
    return None


def _setting(key: str, default: str = "") -> str:
    addon = _addon()
    if addon is None:
        return default
    try:
        value = addon.getSetting(key)
    except Exception:
        return default
    return value if value not in (None, "") else default


def _setting_bool(key: str, default: bool = False) -> bool:
    raw = _setting(key, "true" if default else "false").strip().lower()
    return raw in ("true", "1", "yes", "on")


def _set_setting(key: str, value: str) -> bool:
    addon = _addon()
    if addon is None:
        return False
    try:
        addon.setSetting(key, value)
        return True
    except Exception:
        return False


def _kodi_major() -> int:
    try:
        from resources.lib.fs_utils import kodi_major_version  # type: ignore
        return int(kodi_major_version())
    except Exception:
        return 20


def _profile_dir() -> Path:
    try:
        from resources.lib.fs_utils import get_addon_profile_dir  # type: ignore
        return Path(get_addon_profile_dir(ADDON_ID))
    except Exception:
        return Path.home() / ".flow_cache"


def get_active_service_port() -> int:
    """Puerto real del servicio local (Window prop -> active_port.json -> ajuste -> 18080)."""
    try:
        from resources.lib.utils import get_active_service_port as _gasp  # type: ignore
        port = int(_gasp())
        if port > 0:
            return port
    except Exception:
        pass
    if IN_KODI and xbmcgui is not None:
        try:
            raw = xbmcgui.Window(10000).getProperty("flowproxy.active_port")
            if raw and str(raw).strip().isdigit() and int(raw) > 0:
                return int(raw)
        except Exception:
            pass
    try:
        data = json.loads((_profile_dir() / "active_port.json").read_text(encoding="utf-8"))
        port = int(data.get("port", 0))
        if port > 0:
            return port
    except Exception:
        pass
    raw = _setting("proxy_port", str(DEFAULT_PORT)).strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_PORT


def _notify(message: str, error: bool = False, heading: Optional[str] = None) -> None:
    if not (IN_KODI and xbmcgui is not None):
        return
    try:
        icon = xbmcgui.NOTIFICATION_ERROR if error else xbmcgui.NOTIFICATION_INFO
        xbmcgui.Dialog().notification(heading or L(32135, "Flow IPTV Universal"),
                                      message, icon, 4000)
    except Exception:
        pass


def _player_active() -> bool:
    try:
        from resources.lib.kodi_rpc import is_player_active  # type: ignore
        return bool(is_player_active())
    except Exception:
        pass
    if IN_KODI and xbmc is not None:
        try:
            return bool(xbmc.Player().isPlaying())
        except Exception:
            return False
    return False


# ---------------------------------------------------------------------------
# Cliente HTTP local
# ---------------------------------------------------------------------------

def _http(method: str, path: str, port: Optional[int] = None,
          timeout: float = HTTP_TIMEOUT) -> Tuple[int, bytes]:
    port = port or get_active_service_port()
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
    try:
        conn.request(method, path, headers={"Connection": "close"})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def _http_json(method: str, path: str, timeout: float = HTTP_TIMEOUT) -> Optional[Dict[str, Any]]:
    try:
        status, body = _http(method, path, timeout=timeout)
        if status != 200:
            return None
        data = json.loads(body.decode("utf-8", "replace") or "{}")
        return data if isinstance(data, (dict, list)) else None  # type: ignore[return-value]
    except Exception as exc:
        _log("HTTP %s %s falló: %s" % (method, path, exc))
        return None


def post_sync() -> Optional[Dict[str, Any]]:
    data = _http_json("POST", "/sync", timeout=30.0)
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# Catálogo de canales
# ---------------------------------------------------------------------------

def _parse_m3u(text: str) -> List[Dict[str, Any]]:
    """Fallback limpio: parsea /playlist.m3u a descriptores mínimos."""
    channels: List[Dict[str, Any]] = []
    attrs: Dict[str, str] = {}
    name = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#EXTINF"):
            attrs = {}
            head, _, name = line.partition(",")
            name = name.strip()
            for key, _q, val in _iter_attrs(head):
                attrs[key.lower()] = val
        elif not line.startswith("#"):
            slug = attrs.get("tvg-id") or name
            group = attrs.get("group-title", "")
            low = group.lower()
            if "magma" in low:
                source = "magma"
            elif "disney" in low:
                source = "disney"
            elif "dgo" in low:
                source = "dgo"
            else:
                source = "flow"
            path = urlsplit(line).path.lower()
            channels.append({
                "slug": slug,
                "name": name or slug,
                "group": group,
                "source": source,
                "logo_url": attrs.get("tvg-logo", ""),
                "play_url": line,
                "manifest_kind": "hls" if path.endswith(".m3u8") or "/magma/" in path else "mpd",
                "tvg_id": attrs.get("tvg-id", ""),
            })
            attrs, name = {}, ""
    return channels


def _iter_attrs(head: str):
    i, n = 0, len(head)
    while i < n:
        eq = head.find('="', i)
        if eq < 0:
            break
        start = head.rfind(" ", i, eq) + 1
        end = head.find('"', eq + 2)
        if end < 0:
            break
        yield head[start:eq], '"', head[eq + 2:end]
        i = end + 1


def fetch_channels(group: str = "", query: str = "", source: str = "") -> List[Dict[str, Any]]:
    params = {}
    if group:
        params["group"] = group
    if query:
        params["q"] = query
    if source:
        params["source"] = source
    path = "/api/channels" + ("?" + urlencode(params) if params else "")
    data = _http_json("GET", path, timeout=15.0)
    if isinstance(data, dict):
        data = data.get("channels")  # type: ignore[assignment]
    if isinstance(data, list):
        return [c for c in data if isinstance(c, dict)]
    # Fallback: /playlist.m3u
    try:
        status, body = _http("GET", "/playlist.m3u", timeout=20.0)
        if status != 200:
            return []
        items = _parse_m3u(body.decode("utf-8", "replace"))
    except Exception as exc:
        _log("fallback m3u falló: %s" % exc)
        return []
    if source:
        items = [c for c in items if c.get("source") == source]
    if group:
        items = [c for c in items if c.get("group") == group]
    if query:
        q = query.lower()
        items = [c for c in items if q in str(c.get("name", "")).lower()]
    return items


# ---------------------------------------------------------------------------
# Helpers de directorio Kodi
# ---------------------------------------------------------------------------

def _build_url(**kwargs: str) -> str:
    return PLUGIN_BASE + "?" + urlencode({k: v for k, v in kwargs.items() if v != ""})


def _make_item(label: str, offscreen: bool = True) -> Any:
    try:
        return xbmcgui.ListItem(label=label, offscreen=offscreen)
    except TypeError:
        return xbmcgui.ListItem(label=label)


def _add_folder(label: str, url: str, icon: str = "DefaultFolder.png") -> None:
    item = _make_item(label)
    try:
        item.setArt({"icon": icon, "thumb": icon})
    except Exception:
        pass
    xbmcplugin.addDirectoryItem(_HANDLE, url, item, True)


def _add_action(label: str, url: str, icon: str = "DefaultAddonProgram.png") -> None:
    item = _make_item(label)
    try:
        item.setArt({"icon": icon, "thumb": icon})
    except Exception:
        pass
    xbmcplugin.addDirectoryItem(_HANDLE, url, item, False)


def _end(succeeded: bool = True, content: str = "videos") -> None:
    if _HANDLE < 0:
        return
    try:
        if succeeded and content:
            xbmcplugin.setContent(_HANDLE, content)
        xbmcplugin.endOfDirectory(_HANDLE, succeeded=succeeded, cacheToDisc=False)
    except Exception:
        pass


def _apply_info(item: Any, title: str, plot: str = "", genre: str = "",
                studio: str = "", is_playable: bool = True) -> None:
    try:
        from resources.lib.kodi_views import apply_video_info  # type: ignore
        apply_video_info(item, title=title, plot=plot, genre=genre, studio=studio,
                         mediatype="video", is_playable=is_playable)
        return
    except Exception as exc:
        _log("apply_video_info no disponible: %s" % exc)
    try:
        item.setInfo("video", {"title": title, "plot": plot, "genre": genre})
        if is_playable:
            item.setProperty("IsPlayable", "true")
    except Exception:
        pass


def _channel_item(ch: Dict[str, Any]) -> None:
    name = str(ch.get("name") or ch.get("slug") or "?")
    group = str(ch.get("group") or "")
    item = _make_item(name)
    logo = str(ch.get("logo_url") or "")
    art = {"icon": logo or "DefaultTVShows.png", "thumb": logo or "DefaultTVShows.png"}
    try:
        item.setArt(art)
    except Exception:
        pass
    _apply_info(item, name, plot=group, genre=group, studio=str(ch.get("source") or ""))
    try:
        item.setProperty("IsPlayable", "true")
    except Exception:
        pass
    url = _build_url(action="play", source=str(ch.get("source") or ""),
                     id=str(ch.get("slug") or ""))
    xbmcplugin.addDirectoryItem(_HANDLE, url, item, False)


def _list_channels(channels: List[Dict[str, Any]]) -> None:
    for ch in channels:
        _channel_item(ch)
    _end(True)


def _service_down() -> None:
    _notify(L(32120, "Servicio local no disponible"), error=True)


# ---------------------------------------------------------------------------
# Menús de TV en vivo
# ---------------------------------------------------------------------------

def menu_root() -> None:
    live = _setting_bool("live_native_enabled", True)
    if live:
        _add_folder(L(32101, "TV en Vivo por Categorías"), _build_url(action="categories"),
                    "DefaultGenre.png")
        _add_folder(L(32100, "TV en Vivo (Todos los canales)"), _build_url(action="all_channels"),
                    "DefaultTVShows.png")
        if _setting_bool("magma_enabled", True):
            _add_folder(L(32103, "Canales [17] MAGMA"), _build_url(action="magma"),
                        "DefaultTVShows.png")
        if _setting_bool("disney_enabled", True):
            _add_folder(L(32104, "Disney+ / ESPN y Eventos en Vivo"), _build_url(action="disney"),
                        "DefaultTVShows.png")
        if _setting_bool("enable_dgo_backup", False):
            _add_folder(L(32146, "DGO Backup"), _build_url(action="dgo"),
                        "DefaultTVShows.png")
        _add_folder(L(32102, "Buscar Canal en Vivo"), _build_url(action="search"),
                    "DefaultAddonsSearch.png")
    _add_folder(L(32105, "Asistente de Configuración Guiada"), _build_url(action="wizard"),
                "DefaultAddonService.png")
    _add_folder(L(32106, "Estado y Diagnóstico del Sistema"), _build_url(action="diagnostics"),
                "DefaultAddonService.png")
    _add_action(L(32107, "Sincronizar Catálogo, Bóveda y EPG (/sync)"), _build_url(action="sync"))
    _add_action(L(32108, "Abrir Ajustes del Add-on"), _build_url(action="open_settings"),
                "DefaultAddonProgram.png")
    _end(True, "")


def menu_categories() -> None:
    channels = fetch_channels()
    if not channels:
        _service_down()
        _end(False)
        return
    groups: Dict[str, int] = {}
    for ch in channels:
        g = str(ch.get("group") or "")
        if not g:
            continue
        if (ch.get("source") == "magma" and not _setting_bool("magma_enabled", True)) or \
           (ch.get("source") == "disney" and not _setting_bool("disney_enabled", True)) or \
           (ch.get("source") == "dgo" and not _setting_bool("enable_dgo_backup", False)):
            continue
        groups[g] = groups.get(g, 0) + 1
    for g in sorted(groups):
        _add_folder("%s (%d)" % (g, groups[g]), _build_url(action="group", group=g),
                    "DefaultGenre.png")
    _end(True, "")


def menu_group(group: str) -> None:
    channels = fetch_channels(group=group)
    if not channels:
        _service_down()
        _end(False)
        return
    _list_channels(channels)


def menu_all() -> None:
    channels = fetch_channels()
    if not channels:
        _service_down()
        _end(False)
        return
    if not _setting_bool("magma_enabled", True):
        channels = [c for c in channels if c.get("source") != "magma"]
    if not _setting_bool("disney_enabled", True):
        channels = [c for c in channels if c.get("source") != "disney"]
    if not _setting_bool("enable_dgo_backup", False):
        channels = [c for c in channels if c.get("source") != "dgo"]
    _list_channels(channels)


def menu_source(source: str) -> None:
    channels = fetch_channels(source=source)
    if not channels:
        _service_down()
        _end(False)
        return
    _list_channels(channels)


def menu_search(query: str = "") -> None:
    if not query:
        try:
            query = xbmcgui.Dialog().input(L(32125, "Ingrese término de búsqueda"),
                                           type=xbmcgui.INPUT_ALPHANUM) or ""
        except Exception:
            query = ""
        query = query.strip()
    if not query:
        _end(False)
        return
    channels = fetch_channels(query=query)
    if not channels:
        _notify(L(32126, "Sin resultados para la búsqueda"))
        _end(False)
        return
    _list_channels(channels)


# ---------------------------------------------------------------------------
# Reproducción
# ---------------------------------------------------------------------------

def _find_channel(source: str, slug: str) -> Optional[Dict[str, Any]]:
    for ch in fetch_channels(source=source):
        if str(ch.get("slug")) == slug:
            return ch
    for ch in fetch_channels():
        if str(ch.get("slug")) == slug and (not source or ch.get("source") == source):
            return ch
    return None


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def play_channel(source: str, slug: str) -> None:
    ch = _find_channel(source, slug) if slug else None
    if not ch or not ch.get("play_url"):
        _notify(L(32126, "Sin resultados para la búsqueda"), error=True)
        xbmcplugin.setResolvedUrl(_HANDLE, False, _make_item(""))
        return
    name = str(ch.get("name") or slug)
    item = _make_item(name, offscreen=True)
    ch_source = str(ch.get("source") or source or "").strip().lower()
    play_url = str(ch["play_url"])
    if ch_source == "magma":
        m_headers = str(ch.get("stream_headers") or "").strip()
        if not m_headers:
            try:
                from resources.lib.magma_resolver import MAGMA_STREAM_HEADERS  # type: ignore
                m_headers = MAGMA_STREAM_HEADERS
            except Exception:
                pass
        if m_headers and "|" not in play_url:
            play_url = f"{play_url}|{m_headers}"
    item.setPath(play_url)
    logo = str(ch.get("logo_url") or "")
    if logo:
        try:
            item.setArt({"icon": logo, "thumb": logo})
        except Exception:
            pass
    _apply_info(item, name, plot=str(ch.get("group") or ""), genre=str(ch.get("group") or ""),
                studio=str(ch.get("source") or ""))
    kind = str(ch.get("manifest_kind") or "").strip().lower()
    drm_legacy = str(ch.get("drm_legacy") or "")
    if not drm_legacy and ch_source == "flow" and kind == "mpd":
        ch_id = str(ch.get("channel_id") or "")
        key_id = str(ch.get("key_id") or "")
        ck_params: Dict[str, str] = {}
        if ch_id:
            ck_params["channel_id"] = ch_id
        if name:
            ck_params["name"] = name
        ck_path = "/api/clearkey/" + quote(str(slug), safe="")
        if ck_params:
            ck_path += "?" + urlencode(ck_params)
        ck_resp = _http_json("GET", ck_path, timeout=3.0)
        if isinstance(ck_resp, dict):
            drm_legacy = str(ck_resp.get("drm_legacy") or "")
        else:
            # Fallback a disco sólo si el proxy local no respondió.
            try:
                from resources.lib.flow_keys import get_default_vault  # type: ignore
                vault = get_default_vault()
                if hasattr(vault, "get_clearkey_hex_for_channel"):
                    ck = vault.get_clearkey_hex_for_channel(
                        slug,
                        channel_id=ch_id,
                        canonical_name=name,
                        key_id=key_id,
                    )
                else:
                    ck = vault.get_clearkey_hex(slug)
                if ck:
                    drm_legacy = "org.w3.clearkey|" + ck
            except Exception:
                pass
    if kind and ch_source != "magma":
        try:
            from resources.lib.kodi_views import configure_live_inputstream  # type: ignore
            configure_live_inputstream(
                item,
                manifest_kind=kind,
                stream_headers=str(ch.get("stream_headers") or ""),
                manifest_headers=str(ch.get("manifest_headers") or ""),
                drm_legacy=drm_legacy,
                license_type=str(ch.get("license_type") or ""),
                license_key=str(ch.get("license_key") or ""),
                max_bandwidth=_to_int(ch.get("max_bandwidth")),
                max_resolution=str(ch.get("max_resolution") or ""),
            )
        except Exception as exc:
            _log("configure_live_inputstream falló: %s" % exc, error=True)
    xbmcplugin.setResolvedUrl(_HANDLE, True, item)


# ---------------------------------------------------------------------------
# Sync / PVR
# ---------------------------------------------------------------------------

def do_sync(reload_pvr: bool = False, quiet: bool = False) -> bool:
    result = post_sync()
    if result is None:
        if not quiet:
            _service_down()
        return False
    if reload_pvr and _setting_bool("auto_config_pvr", True) and not _player_active():
        try:
            from resources.lib.kodi_rpc import reload_iptv_simple  # type: ignore
            reload_iptv_simple(require_settled=False)
        except Exception as exc:
            _log("reload_iptv_simple falló: %s" % exc)
    if not quiet:
        _notify(L(32121, "Sincronización completada"))
    return True


def _disney_active() -> bool:
    if not _setting_bool("disney_enabled", True):
        return False
    return (_profile_dir() / "disney_session.json").exists()


def apply_pvr_instance(notify: bool = True) -> bool:
    try:
        from resources.lib import pvr_provision  # type: ignore
    except Exception as exc:
        _log("pvr_provision no disponible: %s" % exc, error=True)
        if notify:
            _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    try:
        try:
            from resources.lib.kodi_rpc import ensure_pvr_iptvsimple_enabled  # type: ignore
            ensure_pvr_iptvsimple_enabled()
        except Exception as exc:
            _log("ensure_pvr_iptvsimple_enabled: %s" % exc)
        interval = _to_int(_setting("pvr_m3u_refresh_mins", "120"), 120) or 120
        interval = max(30, min(720, interval))
        res = pvr_provision.provision_pvr(
            get_active_service_port(),
            enable_epg=_setting_bool("enable_epg", True),
            disney_auto_refresh=_disney_active(),
            refresh_interval_mins=interval,
        )
    except Exception as exc:
        _log("provision_pvr falló: %s" % exc, error=True)
        if notify:
            _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    if notify:
        if getattr(res, "changed", False):
            _notify(L(32132, "Instancia PVR actualizada"))
        else:
            _notify(L(32134, "Sin cambios pendientes en PVR"))
    return True


def safe_reload_pvr() -> None:
    if _player_active():
        _notify(L(32131, "Reproducción activa: detenga el video antes de recargar PVR"),
                error=True)
        return
    try:
        from resources.lib.kodi_rpc import reload_iptv_simple  # type: ignore
        ok = bool(reload_iptv_simple(require_settled=False))
    except Exception as exc:
        _log("reload_iptv_simple falló: %s" % exc, error=True)
        ok = False
    _notify(L(32132, "Instancia PVR actualizada") if ok
            else L(32123, "Error validando archivo o URL"), error=not ok)


def clear_caches() -> None:
    try:
        status, _body = _http("POST", "/api/cache/clear")
        ok = status == 200
    except Exception:
        ok = False
    if ok:
        _notify(L(32133, "Cachés limpiadas"))
    else:
        _service_down()


# ---------------------------------------------------------------------------
# Diagnóstico
# ---------------------------------------------------------------------------

def _get(d: Any, *keys: str, default: Any = "?") -> Any:
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return default if cur is None else cur


def _fmt_ts(ts: Any) -> str:
    try:
        import time as _t
        t = float(ts)
        if t <= 0:
            return "-"
        return _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(t))
    except Exception:
        return "-"


def build_status_text() -> str:
    lines: List[str] = []
    status = _http_json("GET", "/status")
    port = get_active_service_port()
    lines.append("[B]%s[/B]" % L(32135, "Flow IPTV Universal"))
    lines.append("")
    if not isinstance(status, dict):
        lines.append(L(32120, "Servicio local no disponible"))
        lines.append("Puerto: %s" % port)
        status = {}
    else:
        lines.append("Servicio: %s v%s (puerto activo %s)" % (
            _get(status, "service", default=ADDON_ID), _get(status, "version"),
            _get(status, "port", default=port)))
    # Hardware / perfil
    tier = _get(status, "profile", "tier")
    ram = _get(status, "profile", "ram_mib")
    cma = _get(status, "profile", "cma_mib")
    plat = _get(status, "profile", "platform")
    arch = _get(status, "profile", "arch")
    bits = _get(status, "profile", "bits")
    spoof = _get(status, "profile", "spoofed_ram", default=False)
    try:
        from resources.lib.device_profile import (  # type: ignore
            detect_drm_capabilities, get_hardware_info)
        hw = get_hardware_info()
        ram = hw.ram_mib if hw.ram_mib is not None else ram
        cma = hw.cma_mib if hw.cma_mib is not None else cma
        plat, arch, bits, spoof = hw.platform, hw.arch, hw.bits, hw.spoofed_ram
        drm = detect_drm_capabilities(vault_has_keys=_to_int(
            _get(status, "drm", "vault_keys", default=0)) > 0)
        wv = "%s (%s)" % ("sí" if drm.widevine_available else "no", drm.widevine_level)
        ck = "sí" if drm.clearkey_available else "no"
        isa = "sí" if drm.inputstream_adaptive_installed else "no"
    except Exception:
        wv = str(_get(status, "drm", "widevine_level"))
        ck = "sí" if _get(status, "drm", "clearkey_available", default=False) else "no"
        isa = "?"
    lines.append("")
    lines.append("[B]Hardware[/B]")
    lines.append("Perfil: %s (%s)" % (tier, _get(status, "profile", "mode_source")))
    lines.append("Plataforma: %s %s %s-bit" % (plat, arch, bits))
    lines.append("RAM: %s MiB | CMA: %s MiB%s" % (
        ram, cma if cma not in (None, "") else "n/d", " | RAM falsificada" if spoof is True else ""))
    lines.append("")
    lines.append("[B]DRM[/B]")
    lines.append("Widevine: %s" % wv)
    lines.append("ClearKey: %s | inputstream.adaptive: %s" % (ck, isa))
    lines.append("Bóveda: %s claves / %s slugs" % (
        _get(status, "drm", "vault_keys", default=0), _get(status, "drm", "vault_slugs", default=0)))
    lines.append("")
    lines.append("[B]Canales[/B]")
    lines.append("Flow: %s | MAGMA: %s | Disney+ lineales: %s | Disney+ eventos: %s | DGO: %s | Total: %s" % (
        _get(status, "counts", "flow", default=0), _get(status, "counts", "magma", default=0),
        _get(status, "counts", "disney_linear", default=0),
        _get(status, "counts", "disney_events", default=0),
        _get(status, "counts", "dgo", default=0),
        _get(status, "counts", "total", default=0)))
    lines.append("Flow M11 Auth: configurado=%s | sesión=%s" % (
        "sí" if _get(status, "flow_auth", "configured", default=False) else "no",
        "sí" if _get(status, "flow_auth", "has_session", default=False) else "no"))
    lines.append("")
    lines.append("[B]EPG[/B]")
    age = _get(status, "epg", "age_seconds", default=None)
    lines.append("Origen: %s | Edad: %s | Fresca: %s" % (
        _get(status, "epg", "source_kind"),
        "%d min" % (int(age) // 60) if isinstance(age, (int, float)) else "n/d",
        "sí" if _get(status, "epg", "fresh", default=False) else "no"))
    lines.append("")
    lines.append("[B]Disney+[/B]")
    disney_on = bool(
        _get(status, "disney", "active", default=None)
        if _get(status, "disney", "active", default=None) is not None
        else _get(status, "disney", "enabled", default=False)
    )
    lines.append("Activo: %s | Estado: %s | Rol: %s" % (
        "sí" if disney_on else "no",
        _get(status, "disney", "state"),
        _get(status, "disney", "role", default=_setting("disney_session_role", "snapshot_reader"))))
    lines.append("Bindings: %s | Catálogo: %s s | Último refresh: %s" % (
        _get(status, "disney", "bindings_count", default=0),
        _get(status, "disney", "catalog_age_seconds", default="n/d"),
        _fmt_ts(_get(status, "disney", "last_refresh_ts", default=0))))
    lines.append("")
    lines.append("[B]%s[/B]" % L(32146, "DGO Backup"))
    dgo_enabled = bool(_get(status, "dgo", "enabled", default=False))
    if dgo_enabled:
        lines.append(L(32147, "DGO: active=%s | role=%s | channels=%s") % (
            "sí" if _get(status, "dgo", "session_valid", default=False) else "no",
            _get(status, "dgo", "role", default="snapshot_reader"),
            _get(status, "dgo", "channels", default=0),
        ))
    else:
        lines.append(L(32148, "DGO disabled (opt-in in Settings)"))
    lines.append("")
    lines.append("[B]Ajustes[/B]")
    for key in ("magma_enabled", "disney_enabled", "enable_dgo_backup", "enable_epg", "local_logos_only", "prefer_fhd_wl"):
        lines.append("%s: %s" % (key, _get(status, "toggles", key)))
    return "\n".join(lines)


def show_status() -> None:
    text = build_status_text()
    try:
        xbmcgui.Dialog().textviewer(L(32110, "Ver Resumen Completo de Estado"), text)
    except Exception as exc:
        _log("show_status falló: %s" % exc, error=True)


def menu_diagnostics() -> None:
    _add_action(L(32110, "Ver Resumen Completo de Estado"), _build_url(action="status"))
    _add_action(L(32107, "Sincronizar Catálogo, Bóveda y EPG (/sync)"), _build_url(action="sync"))
    _add_action(L(32111, "Configurar /Re-aplicar Instancia PVR 'Flow IPTV'"),
                _build_url(action="apply_pvr"))
    _add_action(L(32112, "Recargar PVR IPTV Simple de Forma Segura"),
                _build_url(action="reload_pvr"))
    _add_action(L(32113, "Limpiar Cachés en Memoria"), _build_url(action="clear_cache"))
    _add_action(L(32108, "Abrir Ajustes del Add-on"), _build_url(action="open_settings"))
    _end(True, "")


# ---------------------------------------------------------------------------
# Asistente
# ---------------------------------------------------------------------------

def _pick_source(heading: str) -> str:
    """Pide origen (archivo local / URL HTTPS). Devuelve '' si se omite."""
    dialog = xbmcgui.Dialog()
    choice = dialog.select(L(32127, "Seleccione origen del activo"),
                           [L(32128, "Archivo local"), L(32129, "URL HTTPS"),
                            L(32130, "Omitir este paso")])
    if choice == 0:
        try:
            path = dialog.browse(1, heading, "files", ".json", False, False, "")
        except Exception:
            path = ""
        return str(path or "").strip()
    if choice == 1:
        value = (dialog.input(heading, type=xbmcgui.INPUT_ALPHANUM) or "").strip()
        if value and not value.lower().startswith("https://"):
            _notify(L(32123, "Error validando archivo o URL"), error=True)
            return ""
        return value
    return ""


def wizard_vault() -> bool:
    source = _pick_source(L(32114, "Importar Bóveda ClearKey (Archivo o URL HTTPS)"))
    if not source:
        return False
    try:
        from resources.lib.flow_keys import import_vault_from_source  # type: ignore
        import_vault_from_source(source)
    except Exception as exc:
        _log("import vault falló: %s" % type(exc).__name__, error=True)
        _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    _set_setting("vault_source", source if source.lower().startswith("https://") else "")
    post_sync()
    _notify(L(32122, "Importación completada correctamente"))
    return True


def wizard_disney() -> bool:
    source = _pick_source(L(32115, "Importar Sesión / Snapshot Disney+ y Elegir Rol"))
    if not source:
        return False
    dialog = xbmcgui.Dialog()
    role_choice = dialog.select(L(32041, "Modo de sesión Disney+ (coordinación multi-equipo)"),
                                [L(32043, "Lector de snapshot (no rota refresh_token)"),
                                 L(32042, "Escritor único (renueva sesión en este equipo)")])
    if role_choice < 0:
        return False
    role = "snapshot_reader" if role_choice == 0 else "single_writer"
    try:
        from resources.lib.disney.session import import_session_from_source  # type: ignore
        import_session_from_source(source, role=role)
    except Exception as exc:
        _log("import disney falló: %s" % type(exc).__name__, error=True)
        _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    _set_setting("disney_session_role", role)
    if source.lower().startswith("https://"):
        _set_setting("disney_session_source", source)
    post_sync()
    _notify(L(32122, "Importación completada correctamente"))
    return True


def wizard_credentials() -> bool:
    source = _pick_source(L(32116, "Importar Credenciales Opcionales de Flow"))
    if not source:
        return False
    try:
        try:
            from resources.lib.flow_proxy import import_flow_credentials_from_source  # type: ignore
        except ImportError:
            import_flow_credentials_from_source = None  # type: ignore[assignment]
        if import_flow_credentials_from_source is not None:
            import_flow_credentials_from_source(source)
        else:
            from resources.lib.utils import fetch_external_asset  # type: ignore
            from resources.lib.fs_utils import atomic_write_bytes  # type: ignore
            raw = fetch_external_asset(source)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("schema")
            target = _profile_dir() / "flow_credentials.json"
            atomic_write_bytes(target, raw, fsync=True, mode=0o600)
    except Exception as exc:
        _log("import credenciales falló: %s" % type(exc).__name__, error=True)
        _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    _set_setting("flow_credentials_source", source if source.lower().startswith("https://") else "")
    post_sync()
    _notify(L(32122, "Importación completada correctamente"))
    return True


def wizard_epg() -> bool:
    dialog = xbmcgui.Dialog()
    value = (dialog.input(L(32117, "Configurar Fuente de Guía EPG Oficial Flow"),
                          defaultt=_setting("epg_source", ""),
                          type=xbmcgui.INPUT_ALPHANUM) or "").strip()
    if not value:
        return False
    try:
        from resources.lib.utils import validate_not_forbidden_epg  # type: ignore
        validate_not_forbidden_epg(value)
    except ValueError:
        _notify(L(32124, "Fuente EPG externa no permitida (use guía oficial Flow)"), error=True)
        return False
    except Exception as exc:
        _log("validate_not_forbidden_epg no disponible: %s" % exc)
        if ("epg" + "share01") in value.lower():
            _notify(L(32124, "Fuente EPG externa no permitida (use guía oficial Flow)"), error=True)
            return False
    if "://" in value and not value.lower().startswith("https://"):
        _notify(L(32123, "Error validando archivo o URL"), error=True)
        return False
    _set_setting("epg_source", value)
    _set_setting("enable_epg", "true")
    post_sync()
    _notify(L(32122, "Importación completada correctamente"))
    return True


def wizard_pvr() -> bool:
    return apply_pvr_instance(notify=True)


def wizard_express() -> None:
    for step in (wizard_vault, wizard_disney, wizard_credentials, wizard_epg):
        try:
            step()
        except Exception as exc:
            _log("paso de asistente falló: %s" % type(exc).__name__, error=True)
    wizard_pvr()


_WIZARD_STEPS = {
    "vault": wizard_vault,
    "disney": wizard_disney,
    "credentials": wizard_credentials,
    "epg": wizard_epg,
    "pvr": wizard_pvr,
}


def menu_wizard() -> None:
    _add_action(L(32118, "Ejecutar Configuración Rápida Completa"), _build_url(action="wizard_run", step="express"))
    _add_action(L(32114, "Importar Bóveda ClearKey (Archivo o URL HTTPS)"), _build_url(action="wizard_run", step="vault"))
    _add_action(L(32115, "Importar Sesión / Snapshot Disney+ y Elegir Rol"), _build_url(action="wizard_run", step="disney"))
    _add_action(L(32116, "Importar Credenciales Opcionales de Flow"), _build_url(action="wizard_run", step="credentials"))
    _add_action(L(32117, "Configurar Fuente de Guía EPG Oficial Flow"), _build_url(action="wizard_run", step="epg"))
    _add_action(L(32111, "Configurar /Re-aplicar Instancia PVR 'Flow IPTV'"), _build_url(action="wizard_run", step="pvr"))
    _end(True, "")


def run_wizard_step(step: str) -> None:
    if step == "express":
        wizard_express()
    elif step in _WIZARD_STEPS:
        fn = globals().get("wizard_" + step, _WIZARD_STEPS[step])
        if fn is not None:
            fn()


# ---------------------------------------------------------------------------
# Enrutado
# ---------------------------------------------------------------------------

def _open_settings() -> None:
    addon = _addon()
    if addon is not None:
        try:
            addon.openSettings()
        except Exception as exc:
            _log("openSettings falló: %s" % exc, error=True)


def _is_plugin_invocation(argv: List[str]) -> bool:
    if len(argv) < 2:
        return False
    first = str(argv[1]).strip()
    if first.isdigit():
        return True
    if first.startswith("-") and first[1:].isdigit():
        return str(argv[0]).startswith("plugin://") or len(argv) >= 3
    return False


def run_script_mode(argv: List[str]) -> int:
    arg = argv[1].strip().lower() if len(argv) >= 2 else ""
    if arg == "sync":
        ok = do_sync(reload_pvr=True)
        return 0 if ok else 1
    if IN_KODI and xbmc is not None:
        xbmc.executebuiltin("ActivateWindow(Videos,%s,return)" % PLUGIN_BASE)
    return 0


def run_plugin_mode(argv: List[str]) -> None:
    global _HANDLE
    _HANDLE = int(argv[1])
    query = argv[2][1:] if len(argv) > 2 and argv[2].startswith("?") else (argv[2] if len(argv) > 2 else "")
    params = dict(parse_qsl(query, keep_blank_values=True))
    action = params.get("action", "")

    if action == "play":
        play_channel(params.get("source", ""), params.get("id", ""))
    elif action == "categories":
        menu_categories()
    elif action == "group":
        menu_group(params.get("group", ""))
    elif action == "all_channels":
        menu_all()
    elif action == "magma":
        menu_source("magma")
    elif action == "disney":
        menu_source("disney")
    elif action == "dgo":
        menu_source("dgo")
    elif action == "search":
        menu_search(params.get("q", ""))
    elif action == "wizard":
        menu_wizard()
    elif action == "wizard_run":
        run_wizard_step(params.get("step", ""))
        _end(False)
    elif action == "diagnostics":
        menu_diagnostics()
    elif action == "status":
        show_status()
        _end(False)
    elif action == "sync":
        do_sync(reload_pvr=False)
        _end(False)
    elif action == "apply_pvr":
        apply_pvr_instance(notify=True)
        _end(False)
    elif action == "reload_pvr":
        safe_reload_pvr()
        _end(False)
    elif action == "clear_cache":
        clear_caches()
        _end(False)
    elif action == "open_settings":
        _open_settings()
        _end(False)
    else:
        menu_root()


def main(argv: Optional[List[str]] = None) -> int:
    global _HANDLE
    _HANDLE = -1
    args = list(sys.argv if argv is None else argv)
    try:
        if _is_plugin_invocation(args):
            run_plugin_mode(args)
            return 0
        return run_script_mode(args)
    except Exception as exc:
        _log("error no controlado: %s: %s" % (type(exc).__name__, exc), error=True)
        _notify(L(32120, "Servicio local no disponible"), error=True)
        if _HANDLE >= 0:
            _end(False)
        return 1


if __name__ == "__main__":
    main()
