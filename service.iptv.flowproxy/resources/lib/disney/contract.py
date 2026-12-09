"""Contrato de red Chrome Web para Disney+ BAMGrid."""
from __future__ import annotations

import re
from typing import Any, Dict


def _strip_bearer(token: str) -> str:
    """Remove an optional Bearer prefix on Python 3.8+ without removeprefix."""
    value = str(token or "").strip()
    prefix = "Bearer "
    if value.startswith(prefix):
        return value[len(prefix):].strip()
    return value


class ChromeWebContract:
    NAME = "chrome_web"
    CLIENT_ID = "disney-svod-3d9324fc"
    SDK_VERSION = "35.6"
    SDK_PLATFORM = "javascript/linux/chrome"
    APP_VERSION = "15f4cd16_bap"
    DSS_EDGE_ACCEPT = "vnd.dss.edge+json; version=2"
    USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/154.0.0.0 Safari/537.36"
    ORIGIN = "https://www.disneyplus.com"
    REFERER = ORIGIN + "/"
    REFRESH_ENDPOINT = "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql"
    GRAPHQL_DEVICE_ENDPOINT = REFRESH_ENDPOINT
    EXPLORE_ENDPOINT = "https://disney.api.edge.bamgrid.com/explore/v1.20/set/13f4892d-23ec-4ad4-8550-032118c25151"
    PLAYBACK_ENDPOINT = "https://disney.playback.edge.bamgrid.com/v7/playback/ctr-regular"
    LICENSE_EVENT_ENDPOINT = "https://disney.playback.edge.bamgrid.com/widevine/v1/obtain-license"
    LICENSE_LINEAR_ENDPOINT = "https://disney.playback.edge.bamgrid.com/widevine/v1/channel/obtain-license"
    WIDEVINE_EVENT_ENDPOINT = LICENSE_EVENT_ENDPOINT
    WIDEVINE_LINEAR_ENDPOINT = LICENSE_LINEAR_ENDPOINT
    BROWSER_API_KEY = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"

    @classmethod
    def _common(cls) -> Dict[str, str]:
        return {"User-Agent": cls.USER_AGENT, "x-bamsdk-client-id": cls.CLIENT_ID,
                "x-bamsdk-version": cls.SDK_VERSION, "x-bamsdk-platform": cls.SDK_PLATFORM,
                "x-application-version": cls.APP_VERSION, "Origin": cls.ORIGIN, "Referer": cls.REFERER}

    @classmethod
    def build_refresh_headers(cls) -> Dict[str, str]:
        h = cls._common(); h.update({"Accept": "application/json", "Content-Type": "application/json", "Authorization": cls.BROWSER_API_KEY}); return h

    @classmethod
    def build_playback_headers(cls, access_token: str) -> Dict[str, str]:
        h = cls._common(); h.update({"Authorization": _strip_bearer(access_token), "x-dss-edge-accept": cls.DSS_EDGE_ACCEPT, "x-dss-feature-filtering": "true", "Accept": "application/vnd.media-service+json", "Content-Type": "application/json"}); return h

    @classmethod
    def build_explore_headers(cls, access_token: str) -> Dict[str, str]:
        h = cls.build_playback_headers(access_token); h["Authorization"] = "Bearer " + _strip_bearer(access_token); h["Accept"] = "application/json"; return h

    @classmethod
    def build_license_headers(cls, access_token: str, rights_context: str, content_length: int) -> Dict[str, str]:
        h = cls._common(); h.update({"Authorization": _strip_bearer(access_token), "Content-Type": "application/octet-stream", "Content-Length": str(content_length), "x-dss-edge-accept": cls.DSS_EDGE_ACCEPT, "Accept": "*/*"})
        if rights_context: h["x-playback-rights-authorization"] = rights_context.strip()
        return h

    @classmethod
    def build_playback_payload(
        cls,
        resource_id: str,
        content_type: str = "live",
        max_resolution: str = "1280x720",
        fps: int = 60,
        include_vp9: bool = False,
        max_slide_duration: str = "15_MIN",
    ) -> Dict[str, Any]:
        req_fps = 30 if int(60 if fps is None else fps) <= 30 else 60
        slide_dur = (
            "4_HOUR"
            if str(max_slide_duration or "").strip().upper() == "4_HOUR"
            else "15_MIN"
        )
        codecs = ["h.264"] + (["vp9"] if include_vp9 else [])
        attrs: Dict[str, Any] = {
            "resolution": {"max": [max_resolution]},
            "protocol": "HTTPS",
            "assetInsertionStrategies": {"point": "SGAI", "range": "SGAI"},
            "playbackInitiationContext": "ONLINE",
            "frameRates": [req_fps],
            "videoSegmentTypes": ["FMP4"],
            "encryption": ["ctr"],
            "codecs": {"video": codecs, "audio": [{"name": "aac", "muxed": False}]},
            "maxSlideDuration": slide_dur,
            "supportsPlaylistFiltering": True,
            "iframe": False,
        }
        if content_type == "live":
            attrs.update({"minLiveSegmentTargetDuration": 3, "supportsVp9Hdr": bool(include_vp9)})
        return {"playbackId": resource_id, "playback": {"attributes": attrs}}


DISNEY_EXPLORE_SETS = ("13f4892d-23ec-4ad4-8550-032118c25151",)
DISNEY_LINEAR_NAMES = {"5f5fe8b4-5274-4424-af85-8ac33ab62128": "ESPN", "7e984bb3-92bc-4c1e-8ed2-c66ad9d996ce": "ESPN 2", "32e79264-0454-4a53-a732-4c7ed7b5ff1f": "ESPN 3", "ec26a05e-a9cc-4db4-804e-77465738e667": "ESPN 4"}
DISNEY_LINEAR_LOGO_SLUGS = {"disney-linear-5f5fe8b4-5274-4424-af85-8ac33ab62128": "espn", "disney-linear-7e984bb3-92bc-4c1e-8ed2-c66ad9d996ce": "espn-2", "disney-linear-32e79264-0454-4a53-a732-4c7ed7b5ff1f": "espn-3", "disney-linear-ec26a05e-a9cc-4db4-804e-77465738e667": "espn-4"}
VALID_DISNEY_BINDING_RE = re.compile(r"^disney-(?:linear|live)-[A-Za-z0-9_-]+$")
