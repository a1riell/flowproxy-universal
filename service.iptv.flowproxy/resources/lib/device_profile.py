from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import platform as _platform
import re
import struct
import sys
import threading
from typing import Optional, Tuple

try:
    from .kodi_rpc import is_addon_installed
except ImportError:
    from resources.lib.kodi_rpc import is_addon_installed


@dataclass(frozen=True)
class DrmCapabilities:
    widevine_level: str
    widevine_available: bool
    clearkey_available: bool
    inputstream_adaptive_installed: bool


@dataclass(frozen=True)
class HardwareInfo:
    ram_mib: Optional[int]
    ram_avail_mib: Optional[int]
    cma_mib: Optional[int]
    spoofed_ram: bool
    arch: str
    bits: int
    platform: str
    cpu_count: int
    soc_hint: str
    py_version: Tuple[int, int]
    embedded_linux: bool = False


@dataclass(frozen=True)
class ProfileParams:
    tier: str
    mode_source: str
    prefer_fhd_wl_default: bool
    local_logos_only_default: bool
    disney_default_resolution: str
    disney_max_bandwidth_bps: int
    http_server_workers: int
    logo_max_concurrent: int
    logo_max_bytes: int
    disney_upstream_concurrency: int
    fhd_cache_max_entries: int
    m3u_cache_max_entries: int
    flow_pool_max_hosts: int
    flow_pool_max_per_host: int
    subprofile: str = ""
    disney_max_fps: int = 60


_CACHE_LOCK = threading.Lock()
_CACHED_HW: Optional[HardwareInfo] = None
_PROFILES = {
    "light": (False, "720p", 8500000, 6, 2, 512 * 1024, 2, 256, 6, 12, 4, 60),
    "balanced": (True, "720p", 8500000, 10, 3, 1024 * 1024, 2, 512, 12, 16, 5, 60),
    "light_linux": (False, "720p", 8500000, 8, 3, 1024 * 1024, 2, 256, 10, 12, 4, 60),
    "high": (True, "1080p", 16000000, 16, 6, 2 * 1024 * 1024, 4, 1024, 24, 24, 8, 60),
}


def parse_proc_meminfo(text: str) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    values = {}
    for line in str(text or "").splitlines():
        m = re.match(r"^(MemTotal|MemAvailable|CmaTotal):\s+(\d+)\s+kB", line.strip())
        if m:
            values[m.group(1)] = int(m.group(2)) // 1024
    return values.get("MemTotal"), values.get("MemAvailable"), values.get("CmaTotal")


def _platform_name() -> str:
    try:
        import xbmc
        checks = (("android", "System.Platform.Android"), ("windows", "System.Platform.Windows"),
                  ("macos", "System.Platform.OSX"), ("ios", "System.Platform.IOS"),
                  ("tvos", "System.Platform.TVOS"), ("linux", "System.Platform.Linux"))
        for name, condition in checks:
            if xbmc.getCondVisibility(condition):
                return name
    except Exception:
        pass
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "android" if os.environ.get("ANDROID_ROOT") or Path("/system/build.prop").is_file() else "linux"
    return "linux"


def detect_embedded_linux() -> bool:
    """True on CoreELEC/LibreELEC-style appliance distros (platform stays 'linux')."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="ignore").lower()
        if "coreelec" in text or "libreelec" in text:
            return True
    except OSError:
        pass
    try:
        return Path("/storage/.kodi").is_dir()
    except OSError:
        return False


def _is_light_linux(hw: HardwareInfo) -> bool:
    return bool(
        hw.platform == "linux" and not hw.spoofed_ram
        and hw.ram_mib is not None and hw.ram_mib <= 1536
        and ((hw.ram_avail_mib is not None and hw.ram_avail_mib >= 400) or hw.embedded_linux)
    )


def _arch(bits: int) -> str:
    raw = str(_platform.machine() or "").lower()
    if raw in ("x86_64", "amd64", "x64"): return "x86_64"
    if raw in ("i386", "i686", "x86"): return "x86"
    if raw in ("aarch64", "arm64") or raw.startswith("armv8"): return "armv8" if bits == 64 else "armv7"
    if raw.startswith("arm"): return "armv7"
    return raw or "unknown"


def _kodi_memory() -> Optional[int]:
    try:
        import xbmc
        m = re.match(r"([\d.]+)\s*(GB|MB|KB)", str(xbmc.getInfoLabel("System.Memory(total)")), re.I)
        if m:
            n = float(m.group(1)); unit = m.group(2).upper()
            return int(n * (1024 if unit == "GB" else 1 if unit == "MB" else 1 / 1024))
    except Exception:
        pass
    return None


def _windows_memory() -> Tuple[Optional[int], Optional[int]]:
    class M(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32), ("total", ctypes.c_uint64), ("avail", ctypes.c_uint64)]
    try:
        m = M(); m.length = ctypes.sizeof(M)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return m.total // (1024 * 1024), m.avail // (1024 * 1024)
    except Exception:
        pass
    return None, None


def _darwin_memory() -> Optional[int]:
    try:
        libc = ctypes.CDLL(None); value = ctypes.c_uint64(0); size = ctypes.c_size_t(ctypes.sizeof(value))
        if libc.sysctlbyname(b"hw.memsize", ctypes.byref(value), ctypes.byref(size), None, 0) == 0:
            return int(value.value // (1024 * 1024))
    except Exception:
        pass
    return None


def _soc_hint() -> str:
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
        for key in ("Hardware", "Model", "model name"):
            m = re.search(r"^" + re.escape(key) + r"\s*:\s*(.+)$", text, re.I | re.M)
            if m:
                return re.sub(r"[^A-Za-z0-9 ._+-]", "", m.group(1)).strip()[:80]
    except OSError:
        pass
    return re.sub(r"[^A-Za-z0-9 ._+-]", "", str(_platform.processor() or "")).strip()[:80]


def detect_hardware() -> HardwareInfo:
    bits = struct.calcsize("P") * 8; plat = _platform_name(); arch = _arch(bits)
    total = avail = cma = None
    if plat == "windows": total, avail = _windows_memory()
    elif plat == "macos": total = _darwin_memory()
    else:
        try: total, avail, cma = parse_proc_meminfo(Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore"))
        except OSError: pass
    if total is None:
        try:
            total = int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024))
        except (AttributeError, OSError, ValueError): total = _kodi_memory()
    spoofed = bool(
        total is not None
        and (
            (bits == 32 and arch.startswith("arm") and total >= 4096)
            or (
                avail is not None
                and avail < 768
                and total > 4 * max(avail, 1)
                and not (2048 <= total <= 4096)
            )
        )
    )
    return HardwareInfo(total, avail, cma, spoofed, arch, bits, plat, os.cpu_count() or 1, _soc_hint(), (sys.version_info.major, sys.version_info.minor),
                        plat == "linux" and detect_embedded_linux())


def classify_hardware(hw: HardwareInfo) -> str:
    if hw.spoofed_ram or (hw.bits == 32 and hw.arch.startswith("arm") and (hw.ram_mib is None or hw.ram_mib <= 1536)) or (hw.ram_mib is not None and hw.ram_mib <= 1536): return "light"
    if hw.ram_mib is not None and hw.ram_mib <= 4096 and (hw.platform == "android" or hw.arch.startswith("arm")):
        return "balanced"
    if hw.ram_mib is not None and hw.ram_mib > 4096 and hw.bits == 64: return "high"
    return "balanced"


def detect_drm_capabilities(vault_has_keys: bool = False) -> DrmCapabilities:
    installed = bool(is_addon_installed("inputstream.adaptive"))
    level = "unknown"
    try:
        import xbmc
        for label in ("System.DRM.WidevineSecurityLevel", "System.DRM.WidevineLevel"):
            candidate = str(xbmc.getInfoLabel(label) or "").strip().upper()
            if candidate in ("L1", "L3"):
                level = candidate
                break
    except Exception:
        pass
    return DrmCapabilities(level, level in ("L1", "L3"), bool(vault_has_keys), installed)


def get_hardware_info() -> HardwareInfo:
    global _CACHED_HW
    with _CACHE_LOCK:
        if _CACHED_HW is None: _CACHED_HW = detect_hardware()
        return _CACHED_HW


def reset_device_profile_cache() -> None:
    global _CACHED_HW
    with _CACHE_LOCK: _CACHED_HW = None


def get_device_profile(mode_override: Optional[str] = None, hw: Optional[HardwareInfo] = None) -> ProfileParams:
    mode = mode_override
    if mode is None:
        try:
            import xbmcaddon
            mode = xbmcaddon.Addon("service.iptv.flowproxy").getSetting("device_profile_mode")
        except Exception: mode = "auto"
    mode = str(mode or "auto").lower(); detected = hw or get_hardware_info(); tier = mode if mode in _PROFILES else classify_hardware(detected)
    sub = tier
    if tier == "light" and mode not in _PROFILES and _is_light_linux(detected): sub = "light_linux"
    vals = _PROFILES[sub]
    local = tier == "light" and sub == "light" and ((detected.cma_mib is not None and detected.cma_mib <= 512) or (detected.ram_mib is not None and detected.ram_mib <= 1280))
    return ProfileParams(tier, "manual" if mode in _PROFILES else "auto", vals[0], local, vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7], vals[8], vals[9], vals[10], sub, vals[11])


def resolve_bool_with_profile(setting_val: str, profile_default: bool) -> bool:
    value = str(setting_val or "auto").strip().lower()
    if value in ("true", "1", "yes"): return True
    if value in ("false", "0", "no"): return False
    return bool(profile_default)


def resolve_disney_resolution(setting_val: str, profile: Optional[ProfileParams] = None) -> Tuple[str, int]:
    p = profile or get_device_profile()
    value = str(setting_val or "auto").lower().strip()
    if value == "720p30":
        return "720p", 5500000
    if value == "1080p":
        return "1080p", max(9000000, p.disney_max_bandwidth_bps)
    if value == "720p":
        return "720p", max(8500000, p.disney_max_bandwidth_bps)
    return p.disney_default_resolution, p.disney_max_bandwidth_bps


def resolve_disney_fps(setting_val: str, profile: Optional[ProfileParams] = None) -> int:
    p = profile or get_device_profile()
    value = str(setting_val or "auto").lower().strip()
    if value == "720p30":
        return 30
    if value == "1080p":
        return 60
    return 30 if int(getattr(p, "disney_max_fps", 60)) <= 30 else 60
