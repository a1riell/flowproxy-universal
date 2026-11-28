"""Batería 2B — Catálogo Disney+ Explore v1.20 y auto-refresco anti-jank.

100 % offline: sesión, HTTP y disco simulados.  Los módulos bajo test se
importan de forma diferida (los otros agentes pueden estar editándolos).
"""

from __future__ import annotations

import base64
import datetime
import importlib
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_MODULES: dict = {}


def _m(dotted: str):
    if dotted not in _MODULES:
        _MODULES[dotted] = importlib.import_module(dotted)
    return _MODULES[dotted]


def _catalog_mod():
    return _m("resources.lib.disney.catalog")


UTC = datetime.datetime.now(datetime.timezone.utc)
ESPN1 = "5f5fe8b4-5274-4424-af85-8ac33ab62128"


class _FakeSession:
    def __init__(self, configured=True, state=None):
        self._configured = configured
        self._state = state or getattr(_m("resources.lib.disney.session").AuthState, "READY")

    def is_configured(self):
        return self._configured

    def get_state(self):
        return self._state

    def get_access_token_snapshot(self, **kwargs):
        return SimpleNamespace(token="tok-fake", token_generation=1, expires_at=time.time() + 3600)

    def refresh_if_generation(self, failed_generation=None, timeout_seconds=15.0):
        return SimpleNamespace(token="tok-refreshed", token_generation=2, expires_at=time.time() + 3600)


def _client(tmp_path, ttl=600.0, playing=None):
    mod = _catalog_mod()
    return mod.DisneyCatalogClient(
        session=_FakeSession(),
        cache_path=tmp_path / "disney_bindings.json",
        ttl_seconds=ttl,
        is_playing=playing,
    )


def _iso(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rid(media_id, channel_id=""):
    raw = json.dumps({"mediaId": media_id, "channelId": channel_id}).encode("utf-8")
    return base64.b64encode(raw).decode("utf-8").rstrip("=")


def _playback(resource_id, content_type="live", avail_id=None):
    action = {"type": "playback", "resourceId": resource_id, "contentType": content_type}
    if avail_id:
        action["availId"] = avail_id
    return action


def _nested(resource_id, levels):
    action = {"type": "playback", "resourceId": resource_id}
    for _ in range(levels):
        action = {"type": "modal", "actions": [action]}
    return action


def _item(actions, title="Evento Disney+", league=None, content_type="live",
          start=None, end=None, state=None):
    return {
        "visuals": {
            "title": title,
            "metastringParts": {"sportsLeague": {"name": league}} if league else {},
            "description": {"full": "Descripción del evento"},
            "badging": {
                "airingEventState": {
                    "state": state or ("live" if content_type == "linear" else "scheduled"),
                    "timeline": {"startTime": start, "endTime": end},
                }
            },
        },
        "actions": actions,
    }


def _doc(items, has_more=False, next_cursor=None):
    st = {"items": items, "pagination": {"hasMore": has_more}}
    if next_cursor is not None:
        st["cursorPagination"] = {"next": next_cursor}
    return {"data": {"set": st}}


def _cursor(offset):
    mod = _catalog_mod()
    return base64.b64encode(
        json.dumps({"offset": offset, "limit": mod.PAGE_LIMIT}).encode("utf-8")
    ).decode("utf-8").rstrip("=")


def _entry(binding, content_type, end_time, category, title):
    mod = _catalog_mod()
    return {
        "binding": binding, "title": title, "content_type": content_type,
        "end_time": end_time, "category": category, "set_id": "set-1",
        "resource_id": _rid("m-" + binding), "version": mod.canonical_hash({binding: {"title": title}}),
    }


def _write_bindings(path, bindings):
    mod = _catalog_mod()
    path.write_text(
        json.dumps({
            "version": 1,
            "sha256": mod.canonical_hash(bindings),
            "generated_at": int(time.time()),
            "bindings": bindings,
        }),
        encoding="utf-8",
    )


# ── Contrato y traversal ───────────────────────────────────────────────────

def test_explore_v1_20_contract_constants():
    mod = _catalog_mod()
    assert "explore/v1.20/set/" in mod.EXPLORE_BASE
    assert mod.MAX_PAGES == 8
    assert mod.PAGE_LIMIT == 50
    assert mod.PLAYING_STALE_REFRESH_SECONDS == 900.0


def test_iter_playback_actions_flat_modal_and_filters():
    mod = _catalog_mod()
    actions = [
        {"type": "playback", "resourceId": "r1"},
        {"type": "modal", "actions": [{"type": "playback", "resourceId": "r2"}]},
        {"type": "playback"},
        "junk",
    ]
    assert [a["resourceId"] for a in mod.iter_playback_actions(actions)] == ["r1", "r2"]


def test_iter_playback_actions_depth_limit():
    mod = _catalog_mod()
    assert [a["resourceId"] for a in mod.iter_playback_actions([_nested("r-shallow", 2)])] == ["r-shallow"]
    assert list(mod.iter_playback_actions([_nested("r-deep", mod._MAX_ACTION_DEPTH + 2)])) == []
    assert list(mod.iter_playback_actions("no-list")) == []


def test_parse_explore_set_normalizes_live_event():
    mod = _catalog_mod()
    rid = _rid("m-live-9", "ch-live-9")
    doc = _doc([_item([_playback(rid)], title="Game 7", league="NBA",
                      start=_iso(UTC - datetime.timedelta(hours=1)),
                      end=_iso(UTC + datetime.timedelta(hours=2)))])
    recs = mod.parse_explore_set(doc)
    assert len(recs) == 1
    rec = recs[0]
    assert rec["binding"] == "disney-live-m-live-9"
    assert rec["title"] == "Game 7"
    assert rec["league"] == "NBA"
    assert rec["content_type"] == "live"
    assert rec["resource_id"] == rid
    assert rec["media_id"] == "m-live-9"
    assert rec["channel_id"] == "ch-live-9"


@pytest.mark.parametrize("channel_id, expected", [
    (ESPN1, "ESPN (DISNEY+)"),
    ("7e984bb3-92bc-4c1e-8ed2-c66ad9d996ce", "ESPN 2 (DISNEY+)"),
    ("32e79264-0454-4a53-a732-4c7ed7b5ff1f", "ESPN 3 (DISNEY+)"),
    ("ec26a05e-a9cc-4db4-804e-77465738e667", "ESPN 4 (DISNEY+)"),
])
def test_parse_explore_set_normalizes_espn_linear_1_to_4(channel_id, expected):
    mod = _catalog_mod()
    rid = _rid("m-espn", channel_id)
    doc = _doc([_item([_playback(rid, content_type="linear", avail_id="avail-espn")],
                      title="Fútbol en vivo", content_type="linear", state="live")])
    rec = mod.parse_explore_set(doc)[0]
    assert rec["binding"] == f"disney-linear-{channel_id}"
    assert rec["title"] == expected
    assert rec["content_type"] == "linear"
    assert rec["channel_id"] == channel_id


def test_legacy_flat_bindings_file_is_normalized(tmp_path):
    mod = _catalog_mod()
    binding = "disney-live-legacy-event"
    (tmp_path / "disney_bindings.json").write_text(
        json.dumps({binding: {"resourceId": "legacy-resource-id", "contentType": "live"}}),
        encoding="utf-8",
    )
    client = _client(tmp_path)
    got = client.get_bindings()
    assert got[binding]["binding"] == binding
    assert got[binding]["resource_id"] == "legacy-resource-id"
    assert got[binding]["content_type"] == "live"
    client.close()


# ── Paginación ─────────────────────────────────────────────────────────────

def test_fetch_set_paginates_until_has_more_false(tmp_path):
    client = _client(tmp_path)
    pages = [
        _doc([_item([_playback(_rid("m1", "ch1"))], title="Página 1")], True, _cursor(50)),
        _doc([_item([_playback(_rid("m2", "ch2"))], title="Página 2")], False),
    ]
    offsets = []

    def fake(url, token):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        offset = int(query.get("offset", ["0"])[0])
        offsets.append(offset)
        return 200, pages[0] if offset == 0 else pages[1]

    client._fetch_page = fake
    entries = client._fetch_set({"id": "set-1", "name": "ESPN", "category": "ESPN"},
                                [SimpleNamespace(token="tok", token_generation=1)], False)
    assert [e["title"] for e in entries] == ["Página 1", "Página 2"]
    assert offsets == [0, 50]


def test_fetch_set_breaks_on_repeated_cursor(tmp_path):
    client = _client(tmp_path)
    calls = []
    page1 = _doc([_item([_playback(_rid("m1", "ch1"))], title="P1")], True, _cursor(50))
    page2 = _doc([_item([_playback(_rid("m2", "ch2"))], title="P2")], True, _cursor(50))

    def fake(url, token):
        calls.append(url)
        return 200, page1 if len(calls) == 1 else page2

    client._fetch_page = fake
    entries = client._fetch_set({"id": "set-1", "name": "ESPN", "category": "ESPN"},
                                [SimpleNamespace(token="tok", token_generation=1)], False)
    assert len(calls) == 2
    assert len(entries) == 2


def test_fetch_set_caps_at_max_pages(tmp_path):
    mod = _catalog_mod()
    client = _client(tmp_path)
    counter = {"n": 0}

    def fake(url, token):
        counter["n"] += 1
        n = counter["n"]
        items = [_item([_playback(_rid(f"m{n}", f"ch{n}"))], title=f"Vista {n}")]
        return 200, _doc(items, True, _cursor(50 * n) if n < mod.MAX_PAGES else None)

    client._fetch_page = fake
    entries = client._fetch_set({"id": "set-1", "name": "Eventos", "category": "Eventos"},
                                [SimpleNamespace(token="tok", token_generation=1)], False)
    assert counter["n"] == mod.MAX_PAGES
    assert len(entries) == mod.MAX_PAGES


def test_fetch_set_retries_once_on_401(tmp_path):
    client = _client(tmp_path)
    statuses = []

    def fake(url, token):
        statuses.append(token)
        if len(statuses) == 1:
            return 401, None
        return 200, _doc([_item([_playback(_rid("m1", "ch1"))], title="Tras 401")], False)

    client._fetch_page = fake
    entries = client._fetch_set({"id": "set-1", "name": "ESPN", "category": "ESPN"},
                                [SimpleNamespace(token="tok-viejo", token_generation=1)], False)
    assert statuses == ["tok-viejo", "tok-refreshed"]
    assert entries[0]["title"] == "Tras 401"


def test_fetch_set_aborts_when_playing(tmp_path):
    client = _client(tmp_path, playing=lambda: True)
    client._fetch_page = lambda url, token: pytest.fail("no debe consultar durante playback")
    assert client._fetch_set({"id": "s", "name": "s", "category": "s"},
                             [SimpleNamespace(token="t", token_generation=1)], True) is None


# ── Filtrado, dedup y SHA-256 ──────────────────────────────────────────────

def test_do_refresh_filters_expired_events(tmp_path):
    client = _client(tmp_path)
    client._refresh_lock.acquire(blocking=False)
    client._fetch_set = lambda *a: [
        _entry("disney-live-evt-old", "live", _iso(UTC - datetime.timedelta(hours=2)), "Eventos", "Vencido"),
        _entry("disney-live-evt-new", "live", _iso(UTC + datetime.timedelta(hours=2)), "Eventos", "Futuro"),
    ]
    assert client._do_refresh(False) is True
    assert list(client._bindings) == ["disney-live-evt-new"]
    client._refresh_lock.release()
    client.close()


def test_do_refresh_prefers_espn_linear_dedup(tmp_path):
    client = _client(tmp_path)
    client._refresh_lock.acquire(blocking=False)
    entries = [
        _entry(f"disney-linear-{ESPN1}", "linear", _iso(UTC - datetime.timedelta(hours=1)), "ESPN", "ESPN 1"),
        _entry(f"disney-linear-{ESPN1}", "linear", None, "ESPN", "ESPN 1 en vivo"),
        _entry("disney-live-evt-old", "live", _iso(UTC - datetime.timedelta(hours=3)), "Eventos", "Vencido"),
    ]
    client._fetch_set = lambda *a: entries
    assert client._do_refresh(False) is True
    assert list(client._bindings) == [f"disney-linear-{ESPN1}"]
    # Las dos variantes del mismo canal lineal se deduplican en una sola entrada.
    assert client._bindings[f"disney-linear-{ESPN1}"]["title"] in ("ESPN 1", "ESPN 1 en vivo")
    client._refresh_lock.release()
    client.close()


def test_canonical_hash_is_sorted_and_stable():
    mod = _catalog_mod()
    a = {"b": {"x": 1}, "a": {"y": 2}}
    b = {"a": {"y": 2}, "b": {"x": 1}}
    assert mod.canonical_hash(a) == mod.canonical_hash(b)
    assert len(mod.canonical_hash(a)) == 64


def test_write_if_changed_rewrites_only_on_digest_change(tmp_path):
    mod = _catalog_mod()
    client = _client(tmp_path)
    bindings = {"disney-live-evt-2": {"binding": "disney-live-evt-2", "title": "Futuro"}}
    digest = mod.canonical_hash(bindings)
    assert client._write_if_changed(bindings, digest) is True
    first = (tmp_path / "disney_bindings.json").read_bytes()
    assert client._write_if_changed(bindings, digest) is False
    assert (tmp_path / "disney_bindings.json").read_bytes() == first
    other = {"disney-live-evt-3": {"binding": "disney-live-evt-3"}}
    assert client._write_if_changed(other, mod.canonical_hash(other)) is True
    assert json.loads((tmp_path / "disney_bindings.json").read_text())["version"] == 1
    client.close()


def test_checked_at_never_goes_backwards_vs_st_mtime(tmp_path):
    client = _client(tmp_path)
    path = tmp_path / "disney_bindings.json"
    bindings = {"disney-linear-espn": {"title": "ESPN", "content_type": "linear"}}
    _write_bindings(path, bindings)
    target = time.time() - 30.0
    os.utime(path, (target, target))
    client._checked_at = target + 100.0
    client.get_bindings()
    assert client._checked_at >= path.stat().st_mtime
    assert client._checked_at >= target + 100.0
    client.close()


# ── Anti-jank y auto-refresco ──────────────────────────────────────────────

def test_get_bindings_allow_stale_is_under_2ms_while_playing(tmp_path):
    path = tmp_path / "disney_bindings.json"
    bindings = {"disney-live-evt-2": {"title": "Futuro", "content_type": "live"}}
    _write_bindings(path, bindings)
    client = _client(tmp_path, ttl=600.0, playing=lambda: True)
    client._checked_at = time.time() - 7200.0

    def _boom(*a, **k):
        raise AssertionError("no debe refrescar durante playback")

    client._do_refresh = _boom
    start = time.monotonic()
    snapshot = client.get_bindings(allow_stale=True)
    elapsed_ms = (time.monotonic() - start) * 1000.0
    assert elapsed_ms < 2.0
    assert snapshot == bindings or "disney-live-evt-2" in snapshot
    assert client._bg_thread is None
    client.close()


def test_background_refresh_starts_when_idle(tmp_path):
    client = _client(tmp_path, playing=lambda: False)
    client._checked_at = time.time() - 7200.0
    aborts = []
    client._do_refresh = lambda abort_if_playing: aborts.append(abort_if_playing) or True
    assert client._maybe_start_background_refresh() is True
    thread = client._bg_thread
    assert thread is not None
    thread.join(timeout=5.0)
    assert aborts == [True]
    client.close()


def test_background_run_aborts_strictly_while_playing(tmp_path):
    client = _client(tmp_path, playing=lambda: True)
    calls = []
    client._do_refresh = lambda abort_if_playing: calls.append(abort_if_playing) or True
    client._refresh_lock.acquire(blocking=False)
    client._background_run()
    assert calls == []
    client.close()


def test_poll_playing_does_not_refresh_before_900s(tmp_path):
    client = _client(tmp_path, ttl=600.0, playing=lambda: True)
    path = tmp_path / "disney_bindings.json"
    bindings = {"disney-live-evt": {"title": "Evento"}}
    _write_bindings(path, bindings)
    refreshes = []
    client._maybe_start_background_refresh = lambda allow_while_playing=False: refreshes.append(allow_while_playing) or True
    old = time.time() - 700.0
    os.utime(path, (old, old))
    client._checked_at = old
    assert client.maybe_refresh_for_poll() is False
    assert refreshes == []
    client.close()


def test_poll_playing_refreshes_after_900s_without_abort(tmp_path):
    client = _client(tmp_path, ttl=600.0, playing=lambda: True)
    path = tmp_path / "disney_bindings.json"
    _write_bindings(path, {"disney-live-evt": {"title": "Evento"}})
    refreshes = []
    client._maybe_start_background_refresh = lambda allow_while_playing=False: refreshes.append(allow_while_playing) or True
    old = time.time() - 950.0
    os.utime(path, (old, old))
    client._checked_at = old
    assert client.maybe_refresh_for_poll() is True
    assert refreshes == [True]
    client.close()


def test_poll_idle_refreshes_after_ttl(tmp_path):
    client = _client(tmp_path, ttl=600.0, playing=lambda: False)
    path = tmp_path / "disney_bindings.json"
    _write_bindings(path, {"disney-live-evt": {"title": "Evento"}})
    refreshes = []
    client._maybe_start_background_refresh = lambda allow_while_playing=False: refreshes.append(allow_while_playing) or True
    old = time.time() - 700.0
    os.utime(path, (old, old))
    client._checked_at = old
    assert client.maybe_refresh_for_poll() is True
    assert refreshes == [False]
    client.close()


def test_playing_refresh_seconds_is_configurable(tmp_path, monkeypatch):
    mod = _catalog_mod()
    client = _client(tmp_path, ttl=60.0, playing=lambda: True)
    path = tmp_path / "disney_bindings.json"
    _write_bindings(path, {"disney-live-evt": {"title": "Evento"}})
    old = time.time() - 400.0
    os.utime(path, (old, old))
    client._checked_at = old
    refreshes = []
    client._maybe_start_background_refresh = lambda allow_while_playing=False: refreshes.append(True) or True

    class _Addon:
        def getSetting(self, key):
            return "300" if key == "disney_playing_refresh_sec" else ""

    monkeypatch.setitem(sys.modules, "xbmcaddon", SimpleNamespace(Addon=lambda _id: _Addon()))
    assert client.maybe_refresh_for_poll() is True
    assert refreshes == [True]
    assert mod.PLAYING_STALE_REFRESH_SECONDS == 900.0  #默认值不变
    client.close()


def test_set_ttl_minutes_clamps_to_contract_range(tmp_path):
    client = _client(tmp_path)
    client.set_ttl_minutes(1)
    assert client.ttl_seconds == 300.0
    client.set_ttl_minutes(999)
    assert client.ttl_seconds == 3600.0
    client.set_ttl_minutes("mal")
    assert 300.0 <= client.ttl_seconds <= 3600.0
    client.close()


def test_close_is_idempotent(tmp_path):
    client = _client(tmp_path)
    client.close()
    client.close()
