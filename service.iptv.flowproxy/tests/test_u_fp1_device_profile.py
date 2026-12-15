"""U-FP-1 unit tests: Adaptive hardware profiles, anti-spoofed RAM, ZTE B866v2 & DRM."""

from __future__ import annotations

import pytest

from resources.lib.device_profile import (
    DrmCapabilities,
    HardwareInfo,
    ProfileParams,
    classify_hardware,
    detect_drm_capabilities,
    detect_hardware,
    get_device_profile,
    get_hardware_info,
    parse_proc_meminfo,
    reset_device_profile_cache,
    resolve_bool_with_profile,
    resolve_disney_resolution,
)


def _hw(
    *,
    ram_mib=2048,
    ram_avail_mib=1200,
    cma_mib=None,
    spoofed_ram=False,
    arch="armv8",
    bits=64,
    platform="android",
    cpu_count=4,
    soc_hint="Amlogic S905X2",
) -> HardwareInfo:
    return HardwareInfo(
        ram_mib=ram_mib,
        ram_avail_mib=ram_avail_mib,
        cma_mib=cma_mib,
        spoofed_ram=spoofed_ram,
        arch=arch,
        bits=bits,
        platform=platform,
        cpu_count=cpu_count,
        soc_hint=soc_hint,
        py_version=(3, 11),
    )


def test_parse_proc_meminfo_real_and_cma():
    sample = (
        "MemTotal:        2015232 kB\n"
        "MemFree:          412000 kB\n"
        "MemAvailable:    1180000 kB\n"
        "CmaTotal:         356352 kB\n"
    )
    total, avail, cma = parse_proc_meminfo(sample)
    assert total == 1968
    assert avail == 1152
    assert cma == 348


def test_stick_1gb_classified_as_light():
    hw = _hw(ram_mib=1023, ram_avail_mib=520, cma_mib=348, arch="armv7", bits=32)
    assert classify_hardware(hw) == "light"
    prof = get_device_profile(mode_override="auto", hw=hw)
    assert prof.tier == "light"
    assert prof.mode_source == "auto"
    assert prof.prefer_fhd_wl_default is False
    assert prof.local_logos_only_default is True
    assert prof.disney_default_resolution == "720p"


def test_spoofed_8gb_on_arm32_forced_to_light():
    # Classic i96d11 kernel lsl #3 spoof: claims 8184 MiB on 32-bit ARM with 490 MiB avail
    meminfo = (
        "MemTotal:        8380416 kB\n"
        "MemAvailable:     501760 kB\n"
        "CmaTotal:         356352 kB\n"
    )
    total, avail, cma = parse_proc_meminfo(meminfo)
    spoofed = bool(total >= 4096)  # 32-bit arm >= 4096
    hw = _hw(ram_mib=total, ram_avail_mib=avail, cma_mib=cma, spoofed_ram=spoofed, arch="armv7", bits=32)
    assert classify_hardware(hw) == "light"
    prof = get_device_profile(mode_override="auto", hw=hw)
    assert prof.tier == "light"


def test_zte_b866v2_2gb_android_tv_classified_as_balanced():
    # ZTE B866v2 (2 GB RAM Android TV, whether 64-bit or 32-bit Kodi userland with ~1968 MiB real RAM)
    hw64 = _hw(ram_mib=1968, ram_avail_mib=1100, cma_mib=320, arch="armv8", bits=64, platform="android")
    hw32 = _hw(ram_mib=1968, ram_avail_mib=1100, cma_mib=320, arch="armv7", bits=32, platform="android")
    assert classify_hardware(hw64) == "balanced"
    assert classify_hardware(hw32) == "balanced"
    prof = get_device_profile(mode_override="auto", hw=hw64)
    assert prof.tier == "balanced"
    assert prof.prefer_fhd_wl_default is True
    assert prof.local_logos_only_default is False


def test_android_tv_2gb_with_tiny_cma_stays_balanced():
    # Android 14 TV boxes 4K usan DMA-BUF heaps y reportan CmaTotal bajo (0-128 MiB): no degradar a light si RAM >= 2048 MiB.
    hw = _hw(ram_mib=2048, ram_avail_mib=1000, cma_mib=128, arch="armv8", bits=64, platform="android")
    assert classify_hardware(hw) == "balanced"


@pytest.mark.parametrize("plat", ["linux", "windows", "macos"])
def test_pc_16gb_64bit_classified_as_high(plat):
    hw = _hw(ram_mib=16384, ram_avail_mib=12000, cma_mib=None, arch="x86_64", bits=64, platform=plat)
    assert classify_hardware(hw) == "high"
    prof = get_device_profile(mode_override="auto", hw=hw)
    assert prof.tier == "high"
    assert prof.disney_default_resolution == "1080p"
    assert prof.disney_max_bandwidth_bps >= 12_000_000
    assert prof.http_server_workers >= 12


@pytest.mark.parametrize("manual_mode", ["light", "balanced", "high"])
def test_manual_profile_override(manual_mode):
    hw = _hw(ram_mib=16384, arch="x86_64", bits=64, platform="linux")
    prof = get_device_profile(mode_override=manual_mode, hw=hw)
    assert prof.tier == manual_mode
    assert prof.mode_source == "manual"


def test_resolve_disney_1080p_never_capped_at_4_5_mbps():
    light_prof = get_device_profile(mode_override="light", hw=_hw(ram_mib=1024, arch="armv7", bits=32))
    # 8.5 Mbps + 60fps default exposes 720p60 + 720p30 for manual-osd; 720p30 opts into 5.5 Mbps + 30fps
    assert light_prof.disney_max_bandwidth_bps == 8_500_000
    assert light_prof.disney_max_fps == 60
    res_auto, bw_auto = resolve_disney_resolution("auto", light_prof)
    assert res_auto == "720p"
    assert bw_auto == 8_500_000

    res_720p30, bw_720p30 = resolve_disney_resolution("720p30", light_prof)
    assert res_720p30 == "720p"
    assert bw_720p30 == 5_500_000

    res_1080, bw_1080 = resolve_disney_resolution("1080p", light_prof)
    assert res_1080 == "1080p"
    assert bw_1080 >= 8_500_000


def test_resolve_bool_with_profile():
    assert resolve_bool_with_profile("auto", True) is True
    assert resolve_bool_with_profile("auto", False) is False
    assert resolve_bool_with_profile("true", False) is True
    assert resolve_bool_with_profile("false", True) is False


def test_detect_hardware_real_host():
    reset_device_profile_cache()
    hw = get_hardware_info()
    assert isinstance(hw, HardwareInfo)
    assert hw.bits in (32, 64)
    assert hw.cpu_count >= 1
    assert isinstance(detect_hardware(), HardwareInfo)


def test_detect_drm_capabilities_sanitized():
    caps = detect_drm_capabilities(vault_has_keys=True)
    assert isinstance(caps, DrmCapabilities)
    assert caps.widevine_level in ("L1", "L3", "unknown")
    assert caps.clearkey_available is True
    assert isinstance(caps, ProfileParams) is False
