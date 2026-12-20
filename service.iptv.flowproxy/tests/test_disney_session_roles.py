"""Batería 2A — Sesión Disney+: single_writer vs snapshot_reader (v2.0.0).

100 % offline: socket bloqueado, HTTP simulado con pools falsos, disco en tmp_path.
Cubre el modo ``snapshot_reader`` en profundidad: nunca invoca refreshToken
upstream ni rota refresh_token, pero sirve tokens vigentes y recarga nuevas
generaciones del archivo o de la fuente.
"""

from __future__ import annotations

import base64
import email.utils
import importlib
import inspect
import json
import logging
import os
import socket
import stat
import sys
import threading
import time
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


def _session_mod():
    return _m("resources.lib.disney.session")


NOW = 1_800_000_000.0
UNTRUSTED_NOW = 1_600_000_000.0
ACCESS_V1 = "ACCESSSECRET_OLD_6b1d9c"
REFRESH_V1 = "REFRESHSECRET_OLD_6b1d9c"
ACCESS_V2 = "ACCESSSECRET_NEW_c9f204"
REFRESH_V2 = "REFRESHSECRET_NEW_c9f204"


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("Tests 100 % offline: se intentó una conexión de red real")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)


def _jwt(exp):
    payload = base64.urlsafe_b64encode(
        json.dumps({"exp": int(exp)}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.firma_mock"


def _session_data(exp, token="", refresh=REFRESH_V1, generation=1, **extra):
    doc = {
        "access_token": token or _jwt(exp),
        "refresh_token": refresh,
        "expires_at": float(exp),
        "expires": float(exp),
        "token_generation": generation,
        "session_epoch": 1,
        "contract_name": "chrome_web",
        "profile_id": "perfil-42",
    }
    doc.update(extra)
    return doc


def _write_session(path, **kwargs):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_session_data(**kwargs)), encoding="utf-8")
    return path


def _refresh_doc(access, refresh, expires_in):
    return {
        "extensions": {
            "sdk": {
                "token": {
                    "accessToken": access,
                    "refreshToken": refresh,
                    "expiresIn": expires_in,
                }
            }
        }
    }


def _http_response(doc, date_header=None, status=200):
    utils = _m("resources.lib.utils")
    headers = {"Date": date_header} if date_header else {}
    return utils.HttpResponse(status=status, headers=headers, body=json.dumps(doc).encode("utf-8"))


class RecordingPool:
    def __init__(self, responder=None):
        self.responder = responder
        self.calls = []
        self._lock = threading.Lock()

    def request(self, method, url, **kwargs):
        with self._lock:
            self.calls.append((method, url, kwargs))
        if self.responder is not None:
            return self.responder(method, url, **kwargs)
        return _http_response(_refresh_doc(_jwt(NOW + 3600), REFRESH_V2, 3600))

    def close(self):
        return None


def _forbidden_pool():
    return RecordingPool(lambda *a, **k: pytest.fail("snapshot_reader NO debe usar HTTP upstream"))


# ── 1. UNCONFIGURED silencioso ─────────────────────────────────────────────

def test_unconfigured_without_session_file_is_silent_and_offline(tmp_path, monkeypatch, caplog):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    monkeypatch.setenv("DISNEY_SESSION_PATH", str(path))
    with caplog.at_level(logging.DEBUG):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(sm, "new_disney_http_pool", lambda: pytest.fail("sin sesión no hay pool"))
            manager = sm.DisneySessionManager()
            assert manager.session_path == path
            assert manager.is_configured() is False
            assert manager.get_state() is sm.AuthState.UNCONFIGURED
            assert manager.get_access_token() is None
            assert manager.get_access_token_snapshot() is None
            assert manager.get_profile_id() is None
            assert manager.force_refresh() is None
            assert manager._pool is None
    assert not path.exists()
    assert caplog.text == ""


# ── 2. Validación de exp y reloj ───────────────────────────────────────────

def test_validate_exp_accepts_absolute_and_jwt_but_fails_closed():
    sm = _session_mod()
    exp = NOW + 1200
    jwt = _jwt(exp)
    assert sm.validate_absolute_epoch_expires(exp, jwt) == exp
    assert sm.validate_absolute_epoch_expires(str(exp), jwt) == exp
    assert sm.validate_absolute_epoch_expires(None, jwt) == exp
    assert sm.validate_absolute_epoch_expires("3600", jwt) == exp
    assert sm.validate_absolute_epoch_expires(exp - 1000, jwt) is None
    assert sm.validate_absolute_epoch_expires(123, "") is None
    assert sm.validate_absolute_epoch_expires(None, "token-sin-jwt") is None


def test_clock_skew_from_date_header_corrects_expiry(tmp_path):
    sm = _session_mod()
    server_now = NOW
    local_now = server_now - 7200.0
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=local_now - 5.0)
    new_exp = server_now + 3600
    new_access = _jwt(new_exp)
    pool = RecordingPool(
        lambda *a, **k: _http_response(
            _refresh_doc(new_access, REFRESH_V2, 3600),
            date_header=email.utils.formatdate(server_now, usegmt=True),
        )
    )
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: local_now,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    snap = manager.get_access_token_snapshot(safety_margin_seconds=180.0)
    assert snap is not None
    assert snap.token == new_access
    assert snap.expires_at == pytest.approx(new_exp)
    assert manager._have_offset is True
    assert manager._clock_offset == pytest.approx(7200.0, abs=2.0)
    assert manager.now() == pytest.approx(server_now, abs=2.0)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["access_token"] == new_access
    assert saved["clock_offset"] == pytest.approx(7200.0, abs=2.0)
    cached = manager.get_access_token_snapshot(safety_margin_seconds=180.0)
    assert cached == snap
    assert len(pool.calls) == 1


@pytest.mark.parametrize("headers", [{}, {"Date": "fecha-no-valida"}])
def test_refresh_without_usable_date_uses_local_clock(tmp_path, headers):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW - 10.0)
    new_exp = NOW + 900
    new_access = _jwt(new_exp)

    def _responder(*a, **k):
        return _http_response(_refresh_doc(new_access, REFRESH_V2, 900), date_header=headers.get("Date"))

    pool = RecordingPool(_responder)
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    snap = manager.get_access_token_snapshot(safety_margin_seconds=180.0)
    assert snap is not None
    assert snap.expires_at == pytest.approx(new_exp)
    assert manager._have_offset is False
    assert manager.now() == pytest.approx(NOW)


def test_untrusted_device_clock_forces_refresh(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=UNTRUSTED_NOW + 3600.0)
    pool = RecordingPool(lambda *a, **k: _http_response(_refresh_doc(_jwt(UNTRUSTED_NOW + 1200), REFRESH_V2, 1200)))
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: UNTRUSTED_NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    assert manager._clock_untrusted() is True
    snap = manager.get_access_token_snapshot(safety_margin_seconds=60.0)
    assert snap is not None
    assert len(pool.calls) == 1


# ── 3. single_writer ───────────────────────────────────────────────────────

def test_single_writer_constants():
    sm = _session_mod()
    assert sm.SESSION_ROLE_SINGLE_WRITER == "single_writer"
    assert sm.SESSION_ROLE_SNAPSHOT_READER == "snapshot_reader"


def test_single_writer_refresh_single_flight_four_threads(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 100.0, generation=1)
    started, release = threading.Event(), threading.Event()
    new_exp = NOW + 3600

    def _responder(*a, **k):
        started.set()
        assert release.wait(timeout=5.0)
        return _http_response(_refresh_doc(_jwt(new_exp), REFRESH_V2, 3600))

    pool = RecordingPool(_responder)
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    barrier = threading.Barrier(4)
    results, errors = [], []

    def _worker():
        barrier.wait(timeout=5.0)
        try:
            results.append(manager.refresh_if_generation(failed_generation=1, timeout_seconds=5.0))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, daemon=True) for _ in range(4)]
    for thread in threads:
        thread.start()
    assert started.wait(timeout=5.0)
    time.sleep(0.15)
    release.set()
    for thread in threads:
        thread.join(timeout=5.0)
        assert not thread.is_alive()
    assert errors == []
    assert len(results) == 4
    assert all(snap.token_generation == 2 for snap in results)
    assert len(pool.calls) == 1
    assert pool.calls[0][0] == "POST"


def test_refresh_post_uses_retry_reused_false(tmp_path, monkeypatch):
    sm = _session_mod()
    utils = _m("resources.lib.utils")
    contract = _m("resources.lib.disney.contract")
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW - 10.0)
    calls = []
    new_exp = NOW + 3600

    def _fake_send_once(self, method, url, headers, timeout, max_bytes, drain_body,
                        body=None, retry_reused=True):
        calls.append({
            "method": method, "url": url, "headers": headers, "timeout": timeout,
            "max_bytes": max_bytes, "body": body, "retry_reused": retry_reused,
        })
        return _http_response(_refresh_doc(_jwt(new_exp), REFRESH_V2, 3600))

    monkeypatch.setattr(utils.HttpKeepAlivePool, "_send_once", _fake_send_once)
    pool = utils.HttpKeepAlivePool(max_hosts=1, max_per_host=1)
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    assert manager.get_access_token_snapshot() is not None
    assert len(calls) == 1
    call = calls[0]
    assert call["method"] == "POST"
    assert call["url"] == contract.ChromeWebContract.GRAPHQL_DEVICE_ENDPOINT
    assert call["retry_reused"] is False
    assert inspect.signature(utils.HttpKeepAlivePool.request).parameters["retry_reused"].default is True
    assert call["max_bytes"] == sm.MAX_RESPONSE_BYTES
    assert b"refreshToken" in (call["body"] or b"")


def test_interprocess_file_lock_acquire_release_and_contention(tmp_path):
    sm = _session_mod()
    lock_path = tmp_path / "anidado" / "disney_session.lock"
    lock = sm.InterProcessFileLock(lock_path, timeout_seconds=0.3, poll_interval=0.01)
    lock.acquire()
    assert lock_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
    with pytest.raises(TimeoutError):
        sm.InterProcessFileLock(lock_path, timeout_seconds=0.05, poll_interval=0.01).acquire()
    mode = lock._mode
    lock.release()
    assert lock_path.exists() is (mode == "flock")
    with sm.InterProcessFileLock(lock_path, timeout_seconds=0.3, poll_interval=0.01) as ctx:
        assert ctx.lock_path == lock_path
    assert lock_path.exists() is (mode == "flock")


def test_lock_recovers_stale_lock_from_dead_pid(tmp_path, monkeypatch):
    sm = _session_mod()
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setattr(sm.InterProcessFileLock, "_pid_alive", staticmethod(lambda pid: False))
    lock_path = tmp_path / "disney_session.lock"
    lock_path.write_text("999999:stale-nonce:1.0\n", encoding="utf-8")
    lock = sm.InterProcessFileLock(lock_path, timeout_seconds=0.3, poll_interval=0.01)
    lock.acquire()
    assert lock._mode == "atomic_file"
    assert str(os.getpid()) in lock_path.read_text(encoding="utf-8")
    assert "stale-nonce" not in lock_path.read_text(encoding="utf-8")
    lock.release()
    assert not lock_path.exists()


def test_lock_does_not_break_lock_owned_by_live_pid(tmp_path, monkeypatch):
    sm = _session_mod()
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setattr(sm.InterProcessFileLock, "_pid_alive", staticmethod(lambda pid: True))
    lock_path = tmp_path / "disney_session.lock"
    original = "4242:live-nonce:1.0\n"
    lock_path.write_text(original, encoding="utf-8")
    with pytest.raises(TimeoutError):
        sm.InterProcessFileLock(lock_path, timeout_seconds=0.05, poll_interval=0.01).acquire()
    assert lock_path.read_text(encoding="utf-8") == original


def test_pid_alive_never_calls_os_kill_on_windows_or_self(monkeypatch):
    sm = _session_mod()
    called = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: called.append((pid, sig)))
    assert sm.InterProcessFileLock._pid_alive(os.getpid()) is True
    assert sm.InterProcessFileLock._pid_alive(0) is False
    assert sm.InterProcessFileLock._pid_alive(-5) is False
    assert called == []
    monkeypatch.setattr(os, "name", "nt")
    assert sm.InterProcessFileLock._pid_alive(99999999) in (True, False)
    assert called == []


def test_atomic_0600_persistence_and_no_token_leaks(tmp_path, monkeypatch, caplog):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    manager = sm.DisneySessionManager(session_path=path, role=sm.SESSION_ROLE_SINGLE_WRITER)
    replaced, fsyncs = [], []
    real_replace, real_fsync = os.replace, os.fsync

    def _spy_replace(src, dst):
        src_path = Path(src)
        assert src_path.parent == path.parent
        if os.name != "nt":
            assert stat.S_IMODE(src_path.stat().st_mode) == 0o600
        replaced.append((src_path, Path(dst)))
        real_replace(src, dst)

    def _spy_fsync(fd):
        fsyncs.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "replace", _spy_replace)
    monkeypatch.setattr(os, "fsync", _spy_fsync)
    with caplog.at_level(logging.DEBUG):
        manager.save_session(_session_data(exp=NOW + 3600, token=ACCESS_V1, refresh=REFRESH_V1))
        assert manager.get_state() is sm.AuthState.READY
        snap = manager.get_access_token_snapshot(safety_margin_seconds=60.0)
        assert snap == manager.get_access_token_snapshot(safety_margin_seconds=60.0)
        assert snap.token == ACCESS_V1
        _write_session(path, exp=NOW - 30.0, token=ACCESS_V1, refresh=REFRESH_V1)
        pool = RecordingPool(lambda *a, **k: _http_response(_refresh_doc(ACCESS_V2, REFRESH_V2, 3600)))
        rotated = sm.DisneySessionManager(
            session_path=path, pool=pool, clock=lambda: NOW,
            role=sm.SESSION_ROLE_SINGLE_WRITER,
        )
        new_snap = rotated.get_access_token_snapshot(safety_margin_seconds=180.0)
    assert new_snap.token == ACCESS_V2
    assert "redacted" in repr(new_snap)
    assert ACCESS_V2 not in repr(new_snap)
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text(encoding="utf-8"))["refresh_token"] == REFRESH_V2
    assert len(replaced) >= 2 and len(fsyncs) >= 2
    assert not list(tmp_path.glob(".disney_sess_*"))
    for secret in (ACCESS_V1, REFRESH_V1, ACCESS_V2, REFRESH_V2):
        assert secret not in caplog.text


def test_single_writer_refresh_rotates_generation(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW - 10.0, generation=7)
    pool = RecordingPool(lambda *a, **k: _http_response(_refresh_doc(ACCESS_V2, REFRESH_V2, 3600)))
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    snap = manager.get_access_token_snapshot()
    assert snap is not None
    assert snap.token_generation == 8
    assert json.loads(path.read_text(encoding="utf-8"))["refresh_token"] == REFRESH_V2


@pytest.mark.parametrize("status", [400, 401, 403])
def test_single_writer_reauth_error_fails_closed(tmp_path, status):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW - 10.0)
    pool = RecordingPool(lambda *a, **k: _http_response({}, status=status))
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    assert manager.get_access_token_snapshot() is None
    assert manager.get_state() is sm.AuthState.REAUTH_REQUIRED


# ── 4. snapshot_reader (modo nuevo) ────────────────────────────────────────

def test_snapshot_reader_serves_valid_access_token_without_upstream(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 3600, token=ACCESS_V1, generation=3,
                   coordinator_managed=True, refresh_token="")
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    snap = manager.get_access_token_snapshot(safety_margin_seconds=180.0)
    assert snap is not None
    assert snap.token == ACCESS_V1
    assert snap.token_generation == 3
    assert manager.get_state() is sm.AuthState.READY
    assert manager._pool.calls == []


def test_snapshot_reader_never_calls_refresh_on_expiration(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW - 50, token=ACCESS_V1, refresh_token=REFRESH_V1,
                   coordinator_managed=True)
    pool = _forbidden_pool()
    manager = sm.DisneySessionManager(
        session_path=path, pool=pool, clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    assert manager.get_access_token_snapshot() is None
    with pytest.raises(sm.ReauthRequiredError):
        manager.refresh_if_generation(failed_generation=1)
    assert manager.force_refresh() is None
    assert pool.calls == []
    assert manager.get_state() in (sm.AuthState.SNAPSHOT_EXPIRED, sm.AuthState.REAUTH_REQUIRED)
    assert json.loads(path.read_text(encoding="utf-8"))["refresh_token"] == REFRESH_V1


def test_snapshot_reader_ignores_401_without_rotating_refresh_token(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 3600, token=ACCESS_V1, refresh_token=REFRESH_V1)
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    snap = manager.get_access_token_snapshot()
    assert snap is not None and snap.token == ACCESS_V1
    # Un 401 aguas arriba no debe provocar rotación ni escritura del archivo.
    before = path.read_bytes()
    manager.force_refresh()  # nunca debe invocar refreshToken upstream
    assert manager._pool.calls == []
    assert path.read_bytes() == before
    assert json.loads(before)["refresh_token"] == REFRESH_V1


def test_snapshot_reader_reloads_new_generation_from_file(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 3600, token=ACCESS_V1, generation=1, coordinator_managed=True)
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    first = manager.get_access_token_snapshot()
    assert first.token == ACCESS_V1
    _write_session(path, exp=NOW + 7200, token=ACCESS_V2, generation=2, coordinator_managed=True)
    os.utime(path, (path.stat().st_atime + 2, path.stat().st_mtime + 2))
    second = manager.get_access_token_snapshot()
    assert second is not None
    assert second.token == ACCESS_V2
    assert second.token_generation == 2
    assert manager.token_generation == 2


def test_snapshot_reader_reloads_from_source_path(tmp_path):
    sm = _session_mod()
    source = tmp_path / "snapshot.json"
    _write_session(source, exp=NOW + 3600, token=ACCESS_V1, generation=5, coordinator_managed=True)
    manager = sm.DisneySessionManager(
        session_path=tmp_path / "disney_session.json",
        pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
        session_source=str(source),
    )
    assert manager.get_access_token_snapshot().token == ACCESS_V1
    _write_session(source, exp=NOW + 7200, token=ACCESS_V2, generation=6, coordinator_managed=True)
    os.utime(source, (source.stat().st_atime + 2, source.stat().st_mtime + 2))
    assert manager.get_access_token_snapshot().token == ACCESS_V2


def test_snapshot_reader_uses_https_snapshot_cache(tmp_path, monkeypatch):
    sm = _session_mod()
    payload = json.dumps(_session_data(exp=NOW + 3600, token=ACCESS_V1, generation=9,
                                       coordinator_managed=True)).encode("utf-8")
    calls = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, amount=-1):
            return payload

    monkeypatch.setattr(
        sm.urllib.request, "urlopen",
        lambda req, timeout=None: calls.append(req.full_url) or _Resp(),
    )
    manager = sm.DisneySessionManager(
        session_path=tmp_path / "disney_session.json",
        pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
        session_source="https://coord.example.invalid/disney_session.json",
        target_dir=tmp_path,
    )
    snap = manager.get_access_token_snapshot()
    assert snap.token == ACCESS_V1
    assert calls == ["https://coord.example.invalid/disney_session.json"]
    cached = tmp_path / "disney_session_snapshot.json"
    assert cached.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(cached.stat().st_mode) == 0o600


def test_coordinator_managed_session_auto_selects_snapshot_reader(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 3600, token=ACCESS_V1, coordinator_managed=True, refresh_token="")
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SINGLE_WRITER,
    )
    manager.get_state()
    assert manager.role == sm.SESSION_ROLE_SNAPSHOT_READER
    assert manager.get_access_token_snapshot().token == ACCESS_V1


def test_snapshot_reader_never_writes_session_file(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 3600, token=ACCESS_V1, coordinator_managed=True)
    before = path.read_bytes()
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    manager.get_access_token_snapshot()
    manager.force_refresh()
    with pytest.raises(PermissionError):
        manager.save_session(_session_data(exp=NOW + 3600))
    assert path.read_bytes() == before


def test_snapshot_reader_near_expiry_goes_to_snapshot_expired(tmp_path):
    sm = _session_mod()
    path = tmp_path / "disney_session.json"
    _write_session(path, exp=NOW + 30, token=ACCESS_V1, coordinator_managed=True)
    manager = sm.DisneySessionManager(
        session_path=path, pool=_forbidden_pool(), clock=lambda: NOW,
        role=sm.SESSION_ROLE_SNAPSHOT_READER,
    )
    assert manager.get_access_token_snapshot(safety_margin_seconds=180.0) is None
    assert manager.get_state() is sm.AuthState.SNAPSHOT_EXPIRED


# ── 5. import_session_from_source ──────────────────────────────────────────

def test_import_session_snapshot_reader_strips_refresh_token(tmp_path):
    sm = _session_mod()
    source = tmp_path / "origen.json"
    source.write_text(json.dumps(_session_data(exp=NOW + 3600, token=ACCESS_V1)), encoding="utf-8")
    data = sm.import_session_from_source(str(source), role=sm.SESSION_ROLE_SNAPSHOT_READER, target_dir=tmp_path)
    assert "refresh_token" not in data
    assert data["coordinator_managed"] is True
    saved = json.loads((tmp_path / "disney_session.json").read_text(encoding="utf-8"))
    assert "refresh_token" not in saved
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "disney_session.json").stat().st_mode) == 0o600


def test_import_session_single_writer_preserves_refresh_token(tmp_path):
    sm = _session_mod()
    source = tmp_path / "origen.json"
    source.write_text(json.dumps(_session_data(exp=NOW + 3600, token=ACCESS_V1)), encoding="utf-8")
    data = sm.import_session_from_source(str(source), role=sm.SESSION_ROLE_SINGLE_WRITER, target_dir=tmp_path)
    assert data["refresh_token"] == REFRESH_V1
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "disney_session.json").stat().st_mode) == 0o600


def test_import_session_rejects_empty_and_invalid(tmp_path):
    sm = _session_mod()
    with pytest.raises(ValueError):
        sm.import_session_from_source("")
    bad = tmp_path / "bad.json"
    bad.write_text('{"refresh_token": "x"}', encoding="utf-8")
    with pytest.raises(ValueError):
        sm.import_session_from_source(str(bad), target_dir=tmp_path)
