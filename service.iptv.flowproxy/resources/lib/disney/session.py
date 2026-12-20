"""
Gestor de sesión Disney+ (BAMGrid) para FlowProxy v1.6.0.

Contrato de rendimiento i96d11:
  * Sin hilos periódicos, sin polling y sin I/O de red al importar ni al instanciar.
  * Sin sesión local (disney_session.json) -> estado UNCONFIGURED, silencioso.
  * Refresh single-flight (Condition) + lock interproceso + doble lectura en disco.
  * El POST refreshToken usa ``retry_reused=False``: nunca se reintenta sobre un
    socket reutilizado (evita doble rotación -> invalid.grant).
  * disney_session.json sólo se reescribe cuando el token rota (0600 + fsync + os.replace).
  * Sin Gist ni XOR legacy. NUNCA se loguean tokens ni rights_context.
"""
from __future__ import annotations

import base64
import email.utils
import enum
import json
import logging
import os
from pathlib import Path
import ssl
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple, Union

from ..utils import HttpKeepAlivePool, create_verified_ssl_context, get_addon_profile_dir
from ..fs_utils import atomic_write_bytes

logger = logging.getLogger("flowproxy_disney_session")

SESSION_FILENAME = "disney_session.json"
SESSION_ROLE_SINGLE_WRITER = "single_writer"
SESSION_ROLE_SNAPSHOT_READER = "snapshot_reader"
LOCK_FILENAME = "disney_session.lock"
MAX_RESPONSE_BYTES = 1024 * 1024
UNAVAILABLE_BACKOFF_SECONDS = 30.0
MIN_VALID_EPOCH = 1_000_000_000.0
# Reloj del dispositivo claramente desfasado (anterior a 2023).
CLOCK_SANE_AFTER = 1_700_000_000.0

REFRESH_MUTATION = (
    "mutation refreshToken($input:RefreshTokenInput!) { "
    "refreshToken(refreshToken:$input) { activeSession{sessionId} } }"
)

# BoundedSemaphore(2) compartido: llamadas upstream de refresh y de Explore.
UPSTREAM_SEMAPHORE = threading.BoundedSemaphore(2)
_UPSTREAM_ACQUIRE_TIMEOUT = 15.0


def new_disney_http_pool() -> HttpKeepAlivePool:
    """Pool keep-alive Disney (TLS verificado, límites estrictos)."""
    return HttpKeepAlivePool(
        ssl_context=create_verified_ssl_context(),
        max_hosts=2,
        max_per_host=2,
        idle_ttl=25.0,
    )


class AuthState(str, enum.Enum):
    UNCONFIGURED = "UNCONFIGURED"
    READY = "READY"
    REFRESHING = "REFRESHING"
    REAUTH_REQUIRED = "REAUTH_REQUIRED"
    TEMPORARILY_UNAVAILABLE = "TEMPORARILY_UNAVAILABLE"
    SNAPSHOT_EXPIRED = "SNAPSHOT_EXPIRED"


class AuthError(Exception):
    """Error base de autenticación Disney."""


class ReauthRequiredError(AuthError):
    """La sesión requiere reautenticación manual (refresh token inválido/ausente)."""


class AuthNetworkError(AuthError):
    """Fallo transitorio de red/upstream."""


class AuthResponseInvalidError(AuthError):
    """Respuesta upstream malformada."""


@dataclass(frozen=True)
class AccessTokenSnapshot:
    token: str
    token_generation: int
    expires_at: float
    session_epoch: int
    contract_name: str = "chrome_web"

    def __repr__(self) -> str:  # nunca exponer el token
        return (
            f"AccessTokenSnapshot(token=<redacted>, gen={self.token_generation}, "
            f"expires_at={self.expires_at:.0f}, epoch={self.session_epoch})"
        )

    __str__ = __repr__


# ---------------------------------------------------------------------------
# Lock interproceso
# ---------------------------------------------------------------------------
class InterProcessFileLock:
    """Lock interproceso: fcntl.flock si existe; si no, O_CREAT|O_EXCL con detección de stale."""

    def __init__(
        self,
        lock_path: Union[str, Path],
        timeout_seconds: float = 10.0,
        poll_interval: float = 0.05,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.timeout_seconds = float(timeout_seconds)
        self.poll_interval = float(poll_interval)
        self._fd: Optional[int] = None
        self._mode: Optional[str] = None
        self._nonce: str = ""

    def __enter__(self) -> "InterProcessFileLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        if pid <= 0:
            return False
        if pid == os.getpid():
            return True
        if os.name == "nt":
            # En Windows os.kill(pid, 0) envía CTRL_C_EVENT (0) a la consola;
            # consultar OpenProcess + GetExitCodeProcess sin señales.
            try:
                import ctypes

                kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
                handle = kernel32.OpenProcess(0x1000, False, int(pid))
                if not handle:
                    return int(ctypes.GetLastError()) == 5  # type: ignore[attr-defined]
                try:
                    exit_code = ctypes.c_ulong(0)
                    if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                        return int(exit_code.value) == 259  # STILL_ACTIVE
                    return True
                finally:
                    kernel32.CloseHandle(handle)
            except Exception:
                return True
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except OSError:
            return True

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        self._nonce = os.urandom(8).hex()

        try:
            import fcntl  # type: ignore[import-not-found]
        except ImportError:
            fcntl = None  # type: ignore[assignment]

        if fcntl is not None:
            try:
                self._fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            except OSError:
                self._fd = None
            if self._fd is not None:
                while True:
                    try:
                        fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self._mode = "flock"
                        return
                    except BlockingIOError:
                        if time.monotonic() - start >= self.timeout_seconds:
                            os.close(self._fd)
                            self._fd = None
                            raise TimeoutError(
                                f"Timeout adquiriendo flock en {self.lock_path.name}"
                            )
                        time.sleep(self.poll_interval)
                    except OSError:
                        # Filesystem sin soporte de flock -> fallback atómico.
                        os.close(self._fd)
                        self._fd = None
                        break

        self._mode = "atomic_file"
        stale_after = max(self.timeout_seconds * 3.0, 30.0)
        while True:
            try:
                fd = os.open(
                    str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600
                )
                try:
                    os.write(fd, f"{os.getpid()}:{self._nonce}:{time.time()}\n".encode())
                finally:
                    os.close(fd)
                return
            except FileExistsError:
                self._maybe_break_stale(stale_after)
                if time.monotonic() - start >= self.timeout_seconds:
                    raise TimeoutError(
                        f"Timeout adquiriendo lock atómico {self.lock_path.name}"
                    )
                time.sleep(self.poll_interval)

    def _maybe_break_stale(self, stale_after: float) -> None:
        try:
            raw = self.lock_path.read_text(encoding="utf-8").strip()
            parts = raw.split(":")
            pid = int(parts[0]) if parts and parts[0].isdigit() else None
            if pid is not None:
                dead = not self._pid_alive(pid)
            else:
                age = time.time() - self.lock_path.stat().st_mtime
                dead = age > stale_after
            if dead and self.lock_path.read_text(encoding="utf-8").strip() == raw:
                os.unlink(str(self.lock_path))
        except (OSError, ValueError):
            pass

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if self._mode == "flock" and fd is not None:
            try:
                import fcntl  # type: ignore[import-not-found]

                fcntl.flock(fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        elif self._mode == "atomic_file":
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if self._nonce and self._nonce in self.lock_path.read_text(encoding="utf-8"):
                    os.unlink(str(self.lock_path))
            except OSError:
                pass
        self._mode = None


# ---------------------------------------------------------------------------
# Validación de expiración
# ---------------------------------------------------------------------------
def _jwt_exp(access_token: str) -> Optional[float]:
    parts = access_token.split(".")
    if len(parts) < 2:
        return None
    try:
        pad = -len(parts[1]) % 4
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * pad).decode("utf-8"))
        exp = claims.get("exp")
        if isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp >= MIN_VALID_EPOCH:
            return float(exp)
    except Exception:
        pass
    return None


def validate_absolute_epoch_expires(raw_exp: Any, access_token: str) -> Optional[float]:
    """Expiración absoluta (epoch >= 1e9) o ``None`` (fail-closed). No adivina valores relativos."""
    exp_val: Optional[float] = None
    if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool):
        if raw_exp >= MIN_VALID_EPOCH:
            exp_val = float(raw_exp)
    elif isinstance(raw_exp, str):
        try:
            val = float(raw_exp.strip())
            if val >= MIN_VALID_EPOCH:
                exp_val = val
        except ValueError:
            pass
    jwt_exp = _jwt_exp(access_token)
    if exp_val is not None and jwt_exp is not None and abs(exp_val - jwt_exp) > 300.0:
        logger.warning("Sesión Disney: 'expires' contradice JWT exp; fail-closed")
        return None
    return exp_val if exp_val is not None else jwt_exp


def _nonempty_str(value: Any) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


# ---------------------------------------------------------------------------
# Gestor de sesión
# ---------------------------------------------------------------------------
class DisneySessionManager:
    """Ciclo de vida del token Disney+. Todo el trabajo ocurre bajo demanda (sin hilos propios)."""

    def __init__(
        self,
        session_path: Optional[Union[str, Path]] = None,
        pool: Optional[HttpKeepAlivePool] = None,
        clock: Callable[[], float] = time.time,
        role: str = SESSION_ROLE_SNAPSHOT_READER,
        session_source: Optional[str] = None,
        target_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._is_refreshing = False
        self._refresh_error: Optional[Exception] = None
        self._explicit_path = Path(session_path) if session_path else None
        self.role = role if role in (SESSION_ROLE_SINGLE_WRITER, SESSION_ROLE_SNAPSHOT_READER) else SESSION_ROLE_SNAPSHOT_READER
        self.session_source = str(session_source or "").strip()
        self._target_dir = Path(target_dir) if target_dir else None
        self._pool = pool
        self._owns_pool = pool is None
        self._pool_lock = threading.Lock()
        self._remote_fetch_lock = threading.Lock()
        self._clock = clock

        self._session: Optional[Dict[str, Any]] = None
        self._snapshot: Optional[AccessTokenSnapshot] = None
        self._stat_sig: Optional[Tuple[int, int, int]] = None
        self._token_generation = 1
        self._session_epoch = 1
        self._clock_offset = 0.0
        self._have_offset = False
        self._unavailable_until = 0.0
        self.state: AuthState = AuthState.UNCONFIGURED

    # -- util -----------------------------------------------------------
    @property
    def session_path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path
        env = os.environ.get("DISNEY_SESSION_PATH")
        if env:
            return Path(env)
        return (self._target_dir or get_addon_profile_dir()) / SESSION_FILENAME

    def _snapshot_local_path(self) -> Path:
        """Ruta local de lectura de snapshot sin realizar I/O de red (segura bajo _cond)."""
        source = self.session_source
        if source.lower().startswith("https://"):
            return (self._target_dir or get_addon_profile_dir()) / "disney_session_snapshot.json"
        return Path(source) if source else self.session_path

    def _maybe_fetch_remote_snapshot(self) -> None:
        """Descarga snapshot HTTPS fuera de ``self._cond`` para no bloquear lectores concurrentes."""
        if self.role != SESSION_ROLE_SNAPSHOT_READER:
            return
        source = self.session_source
        if not source.lower().startswith("https://"):
            return
        cached = (self._target_dir or get_addon_profile_dir()) / "disney_session_snapshot.json"
        with self._remote_fetch_lock:
            now_mono = time.monotonic()
            last_fetch = float(getattr(self, "_last_remote_snapshot_fetch", 0.0))
            if cached.is_file() and (now_mono - last_fetch) < 60.0:
                return
            self._last_remote_snapshot_fetch = now_mono
            try:
                request = urllib.request.Request(source, headers={"User-Agent": "FlowProxy/2.0"})
                try:
                    response_cm = urllib.request.urlopen(
                        request, timeout=15.0, context=create_verified_ssl_context()
                    )
                except TypeError:
                    response_cm = urllib.request.urlopen(request, timeout=15.0)
                with response_cm as response:
                    raw = response.read(MAX_RESPONSE_BYTES)
                try:
                    parsed_doc = json.loads(raw.decode("utf-8"))
                    if isinstance(parsed_doc, dict) and "refresh_token" in parsed_doc:
                        parsed_doc.pop("refresh_token", None)
                        parsed_doc["coordinator_managed"] = True
                        raw = json.dumps(parsed_doc, separators=(",", ":")).encode("utf-8")
                except Exception:
                    pass
                existing = cached.read_bytes() if cached.is_file() else None
                if existing != raw:
                    atomic_write_bytes(cached, raw, mode=0o600, fsync=True)
            except Exception as exc:
                logger.warning("Disney snapshot no disponible (%s)", type(exc).__name__)

    def _snapshot_source_path(self) -> Path:
        self._maybe_fetch_remote_snapshot()
        return self._snapshot_local_path()

    def now(self) -> float:
        """Hora 'servidor' estimada: reloj local + offset aprendido del header Date."""
        return self._clock() + self._clock_offset

    def _clock_untrusted(self) -> bool:
        return (not self._have_offset) and self._clock() < CLOCK_SANE_AFTER

    def is_configured(self) -> bool:
        """Chequeo local barato (stat). Sin red."""
        try:
            return self.session_path.is_file()
        except OSError:
            return False

    @property
    def token_generation(self) -> int:
        with self._cond:
            return self._token_generation

    @property
    def session_epoch(self) -> int:
        with self._cond:
            return self._session_epoch

    def get_state(self) -> AuthState:
        """Estado actual tras recargar de disco si cambió."""
        self._maybe_fetch_remote_snapshot()
        with self._cond:
            self._reload_if_changed_locked()
            return self.state

    def get_profile_id(self) -> Optional[str]:
        self._maybe_fetch_remote_snapshot()
        with self._cond:
            self._reload_if_changed_locked()
            return _nonempty_str((self._session or {}).get("profile_id"))

    def get_session_field(self, name: str) -> Optional[Any]:
        """Campo no secreto de la sesión (p. ej. profile_id, contract_name)."""
        if name in ("access_token", "refresh_token"):
            return None
        self._maybe_fetch_remote_snapshot()
        with self._cond:
            self._reload_if_changed_locked()
            return (self._session or {}).get(name)

    # -- carga de disco -------------------------------------------------
    def _reload_if_changed_locked(self) -> None:
        path = self._snapshot_local_path() if self.role == SESSION_ROLE_SNAPSHOT_READER else self.session_path
        try:
            st = path.stat()
        except OSError:
            if self._session is not None or self.state != AuthState.UNCONFIGURED:
                self._session = None
                self._snapshot = None
                self._stat_sig = None
            if not self._is_refreshing:
                self.state = AuthState.UNCONFIGURED
            return
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if sig == self._stat_sig and self._session is not None:
            return
        data = self._read_json(path)
        self._stat_sig = sig
        if data is None:
            self._session = None
            self._snapshot = None
            self.state = AuthState.REAUTH_REQUIRED
            return
        self._apply_session_locked(data)

    def _apply_session_locked(self, data: Dict[str, Any]) -> Optional[AccessTokenSnapshot]:
        self._session = data
        token = _nonempty_str(data.get("access_token"))
        gen = data.get("token_generation")
        if isinstance(gen, int) and not isinstance(gen, bool) and gen > self._token_generation:
            self._token_generation = gen
        epoch = data.get("session_epoch")
        if isinstance(epoch, int) and not isinstance(epoch, bool) and epoch > self._session_epoch:
            self._session_epoch = epoch
        off = data.get("clock_offset")
        if (
            not self._have_offset
            and isinstance(off, (int, float))
            and not isinstance(off, bool)
            and abs(off) < 10 * 365 * 86400
        ):
            self._clock_offset = float(off)
            self._have_offset = True

        has_refresh = _nonempty_str(data.get("refresh_token")) is not None
        if bool(data.get("coordinator_managed")) and not has_refresh:
            self.role = SESSION_ROLE_SNAPSHOT_READER
        exp = validate_absolute_epoch_expires(
            data.get("expires_at", data.get("expires")), token or ""
        ) if token else None
        if token is None or exp is None:
            self._snapshot = None
            # Sin access_token usable pero con refresh_token se puede recuperar.
            self.state = AuthState.READY if has_refresh else AuthState.REAUTH_REQUIRED
            return None
        self._snapshot = AccessTokenSnapshot(
            token=token,
            token_generation=self._token_generation,
            expires_at=exp,
            session_epoch=self._session_epoch,
            contract_name=str(data.get("contract_name") or "chrome_web"),
        )
        if self.now() >= exp - 60.0 and not has_refresh:
            self.state = AuthState.REAUTH_REQUIRED
        elif not self._is_refreshing:
            self.state = AuthState.READY
        return self._snapshot

    @staticmethod
    def _read_json(path: Path) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    # -- API pública de token ------------------------------------------
    def get_access_token_snapshot(
        self,
        safety_margin_seconds: float = 180.0,
        timeout_seconds: float = 15.0,
    ) -> Optional[AccessTokenSnapshot]:
        """Snapshot vigente; rota el token bajo demanda. ``None`` si no es posible (fail-closed)."""
        self._maybe_fetch_remote_snapshot()
        with self._cond:
            self._reload_if_changed_locked()
            if self.state in (AuthState.UNCONFIGURED, AuthState.REAUTH_REQUIRED):
                return None
            snap = self._snapshot
            if (
                snap is not None
                and not self._clock_untrusted()
                and self.now() < snap.expires_at - safety_margin_seconds
            ):
                return snap
            if self.role == SESSION_ROLE_SNAPSHOT_READER:
                self._reload_if_changed_locked()
                snap = self._snapshot
                if snap is not None and not self._clock_untrusted() and self.now() < snap.expires_at - safety_margin_seconds:
                    return snap
                self.state = AuthState.SNAPSHOT_EXPIRED
                return None
            if time.monotonic() < self._unavailable_until and not self._is_refreshing:
                return None
            failed_gen = snap.token_generation if snap is not None else None
        try:
            return self.refresh_if_generation(failed_gen, timeout_seconds=timeout_seconds)
        except AuthError as exc:
            logger.warning("Disney: no se pudo obtener token vigente (%s)", type(exc).__name__)
            return None
        except Exception as exc:  # noqa: BLE001
            logger.warning("Disney: error inesperado de sesión (%s)", type(exc).__name__)
            return None

    def get_access_token(self, safety_margin_seconds: float = 60.0) -> Optional[str]:
        snap = self.get_access_token_snapshot(safety_margin_seconds=safety_margin_seconds)
        return snap.token if snap else None

    def force_refresh(self, timeout_seconds: float = 15.0) -> Optional[AccessTokenSnapshot]:
        """Reintento tras 401 upstream: rota sólo si nadie avanzó la generación."""
        self._maybe_fetch_remote_snapshot()
        with self._cond:
            self._reload_if_changed_locked()
            failed = self._snapshot.token_generation if self._snapshot else None
        try:
            return self.refresh_if_generation(failed, timeout_seconds=timeout_seconds)
        except AuthError:
            return None

    # -- refresh single-flight -----------------------------------------
    def refresh_if_generation(
        self,
        failed_generation: Optional[int] = None,
        timeout_seconds: float = 15.0,
    ) -> AccessTokenSnapshot:
        if self.role == SESSION_ROLE_SNAPSHOT_READER:
            self._maybe_fetch_remote_snapshot()
            with self._cond:
                self._reload_if_changed_locked()
                snap = self._snapshot
                if snap is not None and self.now() < snap.expires_at - 60.0:
                    return snap
                self.state = AuthState.SNAPSHOT_EXPIRED
            raise ReauthRequiredError("Snapshot Disney expirado")
        deadline = time.monotonic() + max(1.0, float(timeout_seconds))
        with self._cond:
            self._reload_if_changed_locked()
            snap = self._snapshot
            if (
                snap is not None
                and failed_generation is not None
                and snap.token_generation > failed_generation
                and self.now() < snap.expires_at - 60.0
            ):
                return snap
            if self._is_refreshing:
                while self._is_refreshing:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("Timeout esperando refresh concurrente de Disney")
                    self._cond.wait(timeout=min(remaining, 0.25))
                if self._refresh_error is not None:
                    raise self._refresh_error
                if self._snapshot is not None and (
                    failed_generation is None
                    or self._snapshot.token_generation > failed_generation
                ):
                    return self._snapshot
            # Líder
            self._is_refreshing = True
            self._refresh_error = None
            self.state = AuthState.REFRESHING

        try:
            result = self._leader_refresh(failed_generation, deadline)
            with self._cond:
                self.state = AuthState.READY
                self._unavailable_until = 0.0
            return result
        except Exception as exc:
            with self._cond:
                self._refresh_error = exc
                if isinstance(exc, (ReauthRequiredError, AuthResponseInvalidError)):
                    self.state = AuthState.REAUTH_REQUIRED
                else:
                    self.state = AuthState.TEMPORARILY_UNAVAILABLE
                    self._unavailable_until = time.monotonic() + UNAVAILABLE_BACKOFF_SECONDS
            raise
        finally:
            with self._cond:
                self._is_refreshing = False
                self._cond.notify_all()

    def _leader_refresh(
        self, failed_generation: Optional[int], deadline: float
    ) -> AccessTokenSnapshot:
        dest = self.session_path
        if not dest.is_file():
            raise ReauthRequiredError("No hay sesión Disney local")
        lock_timeout = max(deadline - time.monotonic(), 1.0)
        with InterProcessFileLock(dest.parent / LOCK_FILENAME, timeout_seconds=lock_timeout):
            # Doble lectura en disco: otro proceso pudo haber rotado ya.
            disk = self._read_json(dest)
            if disk is None:
                raise ReauthRequiredError("disney_session.json ilegible")
            token = _nonempty_str(disk.get("access_token")) or ""
            exp = validate_absolute_epoch_expires(disk.get("expires_at", disk.get("expires")), token)
            disk_gen = disk.get("token_generation")
            disk_gen = disk_gen if isinstance(disk_gen, int) and not isinstance(disk_gen, bool) else 0
            with self._cond:
                if (
                    token
                    and exp is not None
                    and not self._clock_untrusted()
                    and exp > self.now() + 60.0
                    and (failed_generation is None or disk_gen > failed_generation)
                    and (self._snapshot is None or disk_gen > self._snapshot.token_generation
                         or self._snapshot.token != token)
                ):
                    snap = self._apply_session_locked(disk)
                    try:
                        st = dest.stat()
                        self._stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
                    except OSError:
                        pass
                    if snap is not None:
                        return snap

            refresh_token = _nonempty_str(disk.get("refresh_token"))
            if refresh_token is None:
                raise ReauthRequiredError("Sesión Disney sin refresh_token")

            new_access, new_refresh, expires_in, server_now = self._execute_upstream_refresh(
                refresh_token
            )
            with self._cond:
                self._token_generation = max(
                    self._token_generation,
                    disk_gen if disk_gen else self._token_generation,
                ) + 1
                gen = self._token_generation
                epoch = self._session_epoch
                offset = self._clock_offset

            new_exp = server_now + float(expires_in)
            payload = dict(disk)
            payload["access_token"] = new_access
            payload["refresh_token"] = new_refresh
            payload["expires_at"] = new_exp
            payload["expires"] = new_exp
            payload["token_generation"] = gen
            payload["session_epoch"] = epoch
            if self._have_offset:
                payload["clock_offset"] = offset
            self._persist(payload, dest)  # lanza ReauthRequiredError si falla
            with self._cond:
                snap = self._apply_session_locked(payload)
                try:
                    st = dest.stat()
                    self._stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
                except OSError:
                    pass
            if snap is None:
                raise AuthResponseInvalidError("Token rotado inválido")
            logger.info("Token Disney rotado (gen=%d, expiresIn=%ds)", gen, expires_in)
            return snap

    # -- upstream -------------------------------------------------------
    def _get_pool(self) -> HttpKeepAlivePool:
        if self._pool is None:
            with self._pool_lock:
                if self._pool is None:
                    self._pool = new_disney_http_pool()
        return self._pool

    def _learn_clock_offset(self, date_header: Optional[str]) -> Optional[float]:
        """Devuelve la hora del servidor (epoch) según el header Date y aprende el offset."""
        if not date_header:
            return None
        try:
            dt = email.utils.parsedate_to_datetime(date_header)
            server_epoch = dt.timestamp()
        except (TypeError, ValueError, OverflowError):
            return None
        if server_epoch < CLOCK_SANE_AFTER:
            return None
        local = self._clock()
        offset = server_epoch - local
        # Sólo se adopta el offset si el reloj local está desfasado (> 120 s).
        with self._cond:
            if abs(offset) > 120.0:
                self._clock_offset = offset
                self._have_offset = True
                logger.warning("Reloj local desfasado %.0fs; se usa Date del servidor", offset)
        return server_epoch

    def _execute_upstream_refresh(self, refresh_token: str) -> Tuple[str, str, int, float]:
        try:
            from .contract import ChromeWebContract
        except ImportError as exc:
            raise AuthNetworkError("Contrato de cliente Disney no disponible") from exc

        headers = ChromeWebContract.build_refresh_headers()
        body = json.dumps(
            {
                "operationName": "refreshToken",
                "variables": {"input": {"refreshToken": refresh_token}},
                "query": REFRESH_MUTATION,
            }
        ).encode("utf-8")

        if not UPSTREAM_SEMAPHORE.acquire(timeout=_UPSTREAM_ACQUIRE_TIMEOUT):
            raise AuthNetworkError("Upstream Disney saturado")
        try:
            resp = self._get_pool().request(
                "POST",
                ChromeWebContract.GRAPHQL_DEVICE_ENDPOINT,
                headers=headers,
                timeout=12.0,
                max_bytes=MAX_RESPONSE_BYTES,
                body=body,
                retry_reused=False,  # evita doble rotación (invalid.grant)
            )
        except Exception as exc:
            raise AuthNetworkError(
                f"Error de red en refreshToken ({type(exc).__name__})"
            ) from exc
        finally:
            UPSTREAM_SEMAPHORE.release()

        server_epoch = self._learn_clock_offset(resp.headers.get("Date") if resp.headers else None)
        server_now = server_epoch if server_epoch is not None else self.now()

        status = int(resp.status)
        if status in (400, 401, 403):
            raise ReauthRequiredError(f"BAMGrid rechazó el refresh token (HTTP {status})")
        if status != 200:
            raise AuthNetworkError(f"BAMGrid refreshToken HTTP {status}")
        try:
            doc = json.loads(resp.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthResponseInvalidError("refreshToken: respuesta no es JSON") from exc
        if not isinstance(doc, dict):
            raise AuthResponseInvalidError("refreshToken: JSON inesperado")

        errors = doc.get("errors")
        if errors:
            first = errors[0] if isinstance(errors, list) and errors and isinstance(errors[0], dict) else {}
            ext = first.get("extensions") if isinstance(first.get("extensions"), dict) else {}
            code = str(ext.get("code") or "")
            low = code.lower()
            if any(k in low for k in ("invalid", "revoked", "bad-credentials", "unauthorized")):
                raise ReauthRequiredError(f"Refresh token inválido o revocado ({code})")
            raise AuthResponseInvalidError(f"BAMGrid devolvió error GraphQL ({code or 'sin código'})")

        ext_root = doc.get("extensions") if isinstance(doc.get("extensions"), dict) else {}
        sdk = ext_root.get("sdk") if isinstance(ext_root.get("sdk"), dict) else {}
        info = sdk.get("token") if isinstance(sdk.get("token"), dict) else {}
        access = _nonempty_str(info.get("accessToken"))
        new_refresh = _nonempty_str(info.get("refreshToken"))
        expires_in = info.get("expiresIn")
        if access is None:
            raise AuthResponseInvalidError("BAMGrid no entregó accessToken")
        if new_refresh is None:
            raise AuthResponseInvalidError("BAMGrid no entregó refreshToken rotado")
        if (
            not isinstance(expires_in, (int, float))
            or isinstance(expires_in, bool)
            or expires_in < 60
            or expires_in > 2_592_000
        ):
            raise AuthResponseInvalidError("expiresIn fuera de rango")
        return access, new_refresh, int(expires_in), server_now

    # -- persistencia ---------------------------------------------------
    def _persist(self, data: Dict[str, Any], dest: Path) -> None:
        """Escritura atómica 0600: tmp + fsync + os.replace + fsync(dir)."""
        try:
            atomic_write_bytes(dest, json.dumps(data, indent=2).encode("utf-8"), mode=0o600, fsync=True)
        except Exception as exc:
            logger.error("Fallo persistiendo sesión Disney (%s)", type(exc).__name__)
            with self._cond:  # fail-closed
                self._snapshot = None
                self._session = None
                self._stat_sig = None
            raise ReauthRequiredError("Fallo de persistencia tras rotación de token") from exc

    def save_session(self, data: Dict[str, Any]) -> None:
        """Escribe una sesión nueva (p. ej. importada por herramienta externa)."""
        if self.role == SESSION_ROLE_SNAPSHOT_READER:
            raise PermissionError("snapshot_reader no puede escribir la sesión")
        dest = self.session_path
        with InterProcessFileLock(dest.parent / LOCK_FILENAME, timeout_seconds=10.0):
            self._persist(data, dest)
        with self._cond:
            self._stat_sig = None
            self._reload_if_changed_locked()

    def get_status(self) -> Dict[str, Any]:
        """Estado sanitizado de sesión (sin red y sin exponer tokens)."""
        with self._cond:
            self._reload_if_changed_locked()
            snap = self._snapshot
            state = self.state.value
            gen = self._token_generation
        expires_in = (snap.expires_at - self.now()) if snap is not None else None
        return {
            "state": state,
            "token_generation": gen,
            "expires_in_seconds": round(expires_in, 1) if expires_in is not None else None,
        }

    def close(self) -> None:
        with self._pool_lock:
            pool, self._pool = (self._pool, None) if self._owns_pool else (None, self._pool)
        if pool is not None:
            try:
                pool.close()
            except Exception:
                pass


def import_session_from_source(
    source: str,
    role: str = SESSION_ROLE_SNAPSHOT_READER,
    target_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Importa una sesión local o snapshot HTTPS y la persiste con permisos privados."""
    value = str(source or "").strip()
    if not value:
        raise ValueError("Fuente de sesión vacía")
    if value.lower().startswith("https://"):
        request = urllib.request.Request(value, headers={"User-Agent": "FlowProxy/2.0"})
        try:
            response_cm = urllib.request.urlopen(
                request, timeout=15.0, context=create_verified_ssl_context()
            )
        except TypeError:
            response_cm = urllib.request.urlopen(request, timeout=15.0)
        with response_cm as response:
            raw = response.read(MAX_RESPONSE_BYTES)
    else:
        raw = Path(value).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not _nonempty_str(data.get("access_token")):
        raise ValueError("Snapshot Disney inválido")
    if role == SESSION_ROLE_SNAPSHOT_READER:
        data = dict(data)
        data.pop("refresh_token", None)
        data["coordinator_managed"] = True
    destination = (Path(target_dir) if target_dir else get_addon_profile_dir()) / SESSION_FILENAME
    atomic_write_bytes(destination, json.dumps(data, indent=2).encode("utf-8"), mode=0o600, fsync=True)
    return data
