from __future__ import annotations

from typing import Any

try:
    from .fs_utils import kodi_major_version
except ImportError:
    from resources.lib.fs_utils import kodi_major_version


def apply_video_info(list_item: Any, *, title: str, plot: str = "", genre: str = "", studio: str = "", mediatype: str = "video", is_playable: bool = True) -> None:
    info = {"title": str(title or ""), "plot": str(plot or ""), "genre": str(genre or ""), "studio": str(studio or ""), "mediatype": str(mediatype or "video")}
    if hasattr(list_item, "setProperty"): list_item.setProperty("IsPlayable", "true" if is_playable else "false")
    tag = None
    try: tag = list_item.getVideoInfoTag()
    except Exception: pass
    if tag is not None:
        for method, key in (("setTitle", "title"), ("setPlot", "plot"), ("setGenre", "genre"), ("setStudio", "studio"), ("setMediaType", "mediatype")):
            if hasattr(tag, method) and info[key]:
                try: getattr(tag, method)(info[key])
                except Exception: pass
    elif hasattr(list_item, "setInfo"):
        list_item.setInfo("video", info)


def configure_live_inputstream(list_item: Any, *, manifest_kind: str, stream_headers: str = "", manifest_headers: str = "", drm_legacy: str = "", license_type: str = "", license_key: str = "", max_bandwidth: int = 0, max_resolution: str = "") -> None:
    major = kodi_major_version()
    list_item.setProperty("inputstream", "inputstream.adaptive")
    if major < 21: list_item.setProperty("inputstream.adaptive.manifest_type", str(manifest_kind or "hls"))
    if stream_headers: list_item.setProperty("inputstream.adaptive.stream_headers", str(stream_headers))
    if manifest_headers: list_item.setProperty("inputstream.adaptive.manifest_headers", str(manifest_headers))
    if drm_legacy:
        drm_val = str(drm_legacy)
        if major < 20 and "|" in drm_val and not license_type and not license_key:
            legacy_type, legacy_key = drm_val.split("|", 1)
            if legacy_type.strip():
                list_item.setProperty("inputstream.adaptive.license_type", legacy_type.strip())
            if legacy_key.strip():
                list_item.setProperty("inputstream.adaptive.license_key", legacy_key.strip())
        else:
            list_item.setProperty("inputstream.adaptive.drm_legacy", drm_val)
    if license_type: list_item.setProperty("inputstream.adaptive.license_type", str(license_type))
    if license_key: list_item.setProperty("inputstream.adaptive.license_key", str(license_key))
    if max_bandwidth or max_resolution:
        list_item.setProperty("inputstream.adaptive.stream_selection_type", "fixed-res")
    else:
        list_item.setProperty("inputstream.adaptive.stream_selection_type", "manual-osd")
    if max_bandwidth: list_item.setProperty("inputstream.adaptive.chooser_bandwidth_max", str(int(max_bandwidth)))
    if max_resolution:
        list_item.setProperty("inputstream.adaptive.chooser_resolution_max", str(max_resolution))
        list_item.setProperty("inputstream.adaptive.chooser_resolution_secure_max", str(max_resolution))
