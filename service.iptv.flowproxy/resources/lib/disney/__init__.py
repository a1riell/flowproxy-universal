"""Integración Disney+ sin efectos laterales durante la importación."""

from __future__ import annotations

from importlib import import_module

__all__ = (
    "ChromeWebContract",
    "DisneyResolver",
    "DisneyStreamResolver",
    "PlaybackContext",
    "BindingRecord",
    "DrmEndpointKind",
)
_EXPORTS = {
    "ChromeWebContract": (".contract", "ChromeWebContract"),
    "DisneyResolver": (".resolver", "DisneyResolver"),
    "DisneyStreamResolver": (".resolver", "DisneyStreamResolver"),
    "PlaybackContext": (".resolver", "PlaybackContext"),
    "BindingRecord": (".resolver", "BindingRecord"),
    "DrmEndpointKind": (".resolver", "DrmEndpointKind"),
}


def __getattr__(name):
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(name)
    value = getattr(import_module(target[0], __name__), target[1])
    globals()[name] = value
    return value
