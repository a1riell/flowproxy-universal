"""Pytest configuration and clean cache isolation for service.iptv.flowproxy v2.0.0."""

from __future__ import annotations

from pathlib import Path
import sys
import pytest

_ADDON_DIR = Path(__file__).resolve().parent.parent

# Remove accidental cross-repo entries on sys.path
sys.path = [
    p
    for p in sys.path
    if not any(
        other in str(p)
        for other in ("xuper-universal", "tvstack", "iptv-dev-clone")
    )
]
if str(_ADDON_DIR) not in sys.path:
    sys.path.insert(0, str(_ADDON_DIR))


def reset_caches() -> None:
    """Reset module-level caches between tests."""
    try:
        from resources.lib.i18n import clear_i18n_cache

        clear_i18n_cache()
    except Exception:
        pass

    try:
        from resources.lib.fs_utils import clear_writable_dir_cache

        clear_writable_dir_cache()
    except Exception:
        pass

    try:
        from resources.lib.device_profile import reset_device_profile_cache

        reset_device_profile_cache()
    except Exception:
        pass


@pytest.fixture(autouse=True)
def _clean_per_test():
    reset_caches()
    yield
    reset_caches()
