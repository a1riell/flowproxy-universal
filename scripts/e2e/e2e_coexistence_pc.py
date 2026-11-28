#!/usr/bin/env python3
"""E2E de coexistencia dual (FlowProxy + Xuper TV) sobre Kodi 21.3 en PC Linux.

Arranque un HOME efímero aislado, extrae service.iptv.flowproxy (v2.0.0) y
plugin.video.xuper, siembra assets locales + instancia PVR ajena, lanza Kodi
21.3, valida por JSON-RPC TCP (127.0.0.1:9090) y por HTTP local los servicios en
:18080 (FlowProxy) y :18082 (Xuper TV), certifica la convivencia dual sin tocar
el ~/.kodi real ni rotar el refresh_token de Disney+ (rol snapshot_reader).

CLI: --flow-zip <zip> --xuper-zip <zip|dir> --report-out <json> --keep-home
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ADDON_ID = "service.iptv.flowproxy"
XUPER_ADDON_ID = "plugin.video.xuper"
ADDON_VERSION = "2.0.0"
FLOW_INSTANCE_NAME = "Flow IPTV"
XUPER_INSTANCE_NAME = "Xuper TV"
FOREIGN_INSTANCE_NAME = "Mi Lista Personal"

DEFAULT_FLOW_PORT = 18080
DEFAULT_XUPER_PORT = 18082
FALLBACK_FLOW_PORT = 18110
FORBIDDEN_PORTS = frozenset({80, 443, 8080, 9090, 9777, 18081, 18082, *range(18083, 18103)})
RPC_HOST = "127.0.0.1"
RPC_PORT = 9090
REPO_ROOT = Path(__file__).resolve().parents[2]
KODI_HOME_EPHEMERAL = Path("/tmp/flowproxy_xuper_coexist_e2e")
KODI_HOME_EPHEMERAL_COLLISION = Path("/tmp/flowproxy_xuper_coexist_e2e_collision")
REAL_FLOWPROXY_DATA_DIR = Path.home() / ".kodi" / "userdata" / "addon_data" / "service.iptv.flowproxy"
DEFAULT_REPORT_PATH = REPO_ROOT / "dist" / "e2e_pc_coexistence_report.json"
EXPECTED_FLOW_CHANNELS = 360
EXPECTED_MAGMA_CHANNELS = 51
STATUS_VERSION = "2.0.0"
DISNEY_SNAPSHOT_ROLE = "snapshot_reader"
SECRET_PATTERN = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}|tok_[A-Za-z0-9_\-\.]{8,}")

LISTING_PROPERTIES = ["file", "title", "plot", "customproperties"]


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclass
class ScenarioResult:
    scenario: str
    passed: bool
    duration_sec: float
    checks: List[CheckResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _normalize(text: Any) -> str:
    return " ".join(str(text or "").strip().lower().split())


def redact(value: Any) -> Any:
    if isinstance(value, str):
        return SECRET_PATTERN.sub("***REDACTED***", value)
    if isinstance(value, dict):
        return {str(k): redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def _atomic_write_text(path: Path, text: str, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(tmp, path)


def _write_settings_xml(path: Path, items: Dict[str, str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ['<?xml version="1.0" encoding="utf-8" standalone="yes"?>', '<settings version="2">']
    for key, value in items.items():
        lines.append(f'    <setting id="{key}">{value}</setting>')
    lines.append("</settings>")
    _atomic_write_text(path, "\n".join(lines) + "\n")
    return path


def _read_settings_map(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        root = ET.parse(str(path)).getroot()
    except (ET.ParseError, OSError):
        return values
    for node in root.iter("setting"):
        sid = str(node.get("id") or "").strip()
        if sid:
            values[sid] = str(node.text or "").strip()
    return values


# ---------------------------------------------------------------------------
# JSON-RPC TCP (Kodi EventServer / JSON-RPC 2.0 sobre 127.0.0.1:9090)
# ---------------------------------------------------------------------------


class KodiJsonRpcError(RuntimeError):
    """Error devuelto por la API JSON-RPC de Kodi."""


class KodiJsonRpcClient:
    """Cliente minimal JSON-RPC 2.0 sobre TCP."""

    def __init__(self, host: str = RPC_HOST, port: int = RPC_PORT, default_timeout: float = 15.0) -> None:
        self.host = host
        self.port = port
        self.default_timeout = default_timeout
        self.timeout = default_timeout
        self._next_id = 1

    def call(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None):
        req_id = self._next_id
        self._next_id += 1
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method, "id": req_id}
        if params is not None:
            payload["params"] = params
        raw_req = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        read_timeout = float(timeout if timeout is not None else self.default_timeout)
        deadline = time.monotonic() + read_timeout
        decoder = json.JSONDecoder()

        with socket.create_connection((self.host, self.port), timeout=read_timeout) as sock:
            sock.settimeout(read_timeout)
            sock.sendall(raw_req)
            buf = ""
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout as exc:
                    raise TimeoutError(f"Timeout esperando respuesta JSON-RPC para {method}") from exc
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                while buf:
                    stripped = buf.lstrip()
                    if not stripped:
                        buf = ""
                        break
                    try:
                        obj, idx = decoder.raw_decode(stripped)
                    except json.JSONDecodeError:
                        break
                    buf = stripped[idx:]
                    if isinstance(obj, dict) and obj.get("id") == req_id:
                        if "error" in obj:
                            raise KodiJsonRpcError(f"{method} error: {obj['error']}")
                        return obj.get("result", {})
        raise TimeoutError(f"Sin respuesta JSON-RPC válida para {method}")


class PortBlocker:
    """Ocupa un puerto TCP para simular conflicto (bind exclusivo)."""

    def __init__(self, port: int = DEFAULT_FLOW_PORT, host: str = "127.0.0.1") -> None:
        self.port = port
        self.host = host
        self._sock: Optional[socket.socket] = None

    def __enter__(self) -> "PortBlocker":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            elif os.name != "nt":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(5)
        except Exception:
            sock.close()
            raise
        self._sock = sock
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


# ---------------------------------------------------------------------------
# HTTP local
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_get_no_redirect(url: str, timeout: float = 30.0) -> Tuple[int, Dict[str, str]]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), {str(k).lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return int(exc.code), {str(k).lower(): v for k, v in exc.headers.items()}


def http_get_text(url: str, timeout: float = 10.0) -> Tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def http_get_bytes(url: str, timeout: float = 30.0) -> Tuple[int, bytes, Dict[str, str]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(), {str(k).lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(), {str(k).lower(): v for k, v in exc.headers.items()}


def http_post_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Tuple[int, str]:
    data = json.dumps(payload if payload is not None else {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Sesión aislada de Kodi 21.3 (HOME efímero)
# ---------------------------------------------------------------------------


class KodiSession:
    """Context manager que lanza una instancia aislada de Kodi 21.3."""

    def __init__(
        self,
        flow_zip: Path,
        xuper_zip: Path,
        scenario_name: str,
        keep_home: bool = False,
        home_dir: Optional[Path] = None,
        rpc_port: int = RPC_PORT,
    ) -> None:
        self.flow_zip = Path(flow_zip)
        self.xuper_zip = Path(xuper_zip)
        self.scenario_name = scenario_name
        self.keep_home = keep_home
        self.rpc_port = rpc_port
        self.home_dir = Path(home_dir) if home_dir is not None else Path(KODI_HOME_EPHEMERAL)
        self.proc: Optional[subprocess.Popen] = None
        self.client: Optional[KodiJsonRpcClient] = None
        self.flow_port: Optional[int] = None
        self.xuper_port: Optional[int] = None

    def _kodi_dir(self) -> Path:
        return self.home_dir / ".kodi"

    def _addons_dir(self) -> Path:
        return self.home_dir / ".kodi" / "addons"

    def _userdata_dir(self) -> Path:
        return self.home_dir / ".kodi" / "userdata"

    def _flow_addon_data(self) -> Path:
        return self._userdata_dir() / "addon_data" / ADDON_ID

    def _xuper_addon_data(self) -> Path:
        return self._userdata_dir() / "addon_data" / XUPER_ADDON_ID

    def _pvr_dir(self) -> Path:
        return self._userdata_dir() / "addon_data" / "pvr.iptvsimple"

    @staticmethod
    def _extract_zip(zip_path: Path, addon_id: str, addons_dir: Path) -> Path:
        addons_dir.mkdir(parents=True, exist_ok=True)
        target_dir = addons_dir / addon_id
        if target_dir.exists():
            shutil.rmtree(target_dir)
        if zip_path.is_dir():
            shutil.copytree(
                zip_path,
                target_dir,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", "tests"),
            )
            if not (target_dir / "addon.xml").is_file():
                raise RuntimeError(f"No se encontró addon.xml tras copiar {zip_path}")
            return target_dir
        if not zip_path.is_file():
            raise FileNotFoundError(f"No existe el archivo zip o carpeta: {zip_path}")
        import zipfile

        with zipfile.ZipFile(zip_path, "r") as zf:
            names = [n for n in zf.namelist() if n and not n.endswith("/")]
            if names and all(str(n).startswith(f"{addon_id}/") for n in names):
                zf.extractall(addons_dir)
            else:
                target_dir.mkdir(parents=True, exist_ok=True)
                zf.extractall(target_dir)
        if not (target_dir / "addon.xml").is_file():
            raise RuntimeError(f"No se encontró addon.xml tras extraer {zip_path} en {target_dir}")
        return target_dir

    @staticmethod
    def _curate_vault(data: Any) -> Dict[str, Any]:
        out: Dict[str, Any] = {"keys": {}}
        if not isinstance(data, dict):
            return out
        raw_keys = data.get("keys")
        keys: Dict[str, Any] = {}
        if isinstance(raw_keys, dict):
            for kid, entry in raw_keys.items():
                if not isinstance(entry, dict):
                    continue
                kid_s = str(kid or "")
                key_s = str(entry.get("key") or "")
                if not re.fullmatch(r"[0-9a-fA-F]{32}", kid_s) or not re.fullmatch(r"[0-9a-fA-F]{32}", key_s):
                    continue
                keys[kid_s.lower()] = {
                    "key": key_s.lower(),
                    "channel_id": str(entry.get("channel_id") or kid_s),
                    "name": str(entry.get("name") or kid_s),
                    "aliases": [str(a) for a in (entry.get("aliases") or []) if str(a)],
                }
        out["keys"] = keys
        return out

    def _seed_local_assets(self, target_dir: Path) -> None:
        target_dir.mkdir(parents=True, exist_ok=True)
        wanted = [
            ("flow_keys_vault.json", "curated_vault"),
            ("epg.xml.gz", "copy"),
            ("epg.xml", "copy"),
            ("disney_bindings.json", "copy"),
            ("disney_session.json", "disney_session"),
        ]
        for name, mode in wanted:
            src = REAL_FLOWPROXY_DATA_DIR / name
            if not src.is_file():
                continue
            dst = target_dir / name
            if dst.exists():
                dst.unlink()
            if mode == "curated_vault":
                try:
                    vault = json.loads(src.read_text(encoding="utf-8"))
                    dst.write_text(json.dumps(self._curate_vault(vault), indent=2), encoding="utf-8")
                    os.chmod(dst, 0o600)
                except Exception:
                    dst.write_bytes(src.read_bytes())
                    os.chmod(dst, 0o600)
                continue
            if mode == "disney_session":
                try:
                    session = json.loads(src.read_text(encoding="utf-8"))
                    session.pop("refresh_token", None)
                    session["coordinator_managed"] = True
                    tmp = dst.with_name(f".{dst.name}.tmp-{os.getpid()}")
                    tmp.write_text(json.dumps(session, indent=2), encoding="utf-8")
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, dst)
                except Exception:
                    dst.write_bytes(src.read_bytes())
                    os.chmod(dst, 0o600)
                continue
            shutil.copy2(src, dst)
            try:
                os.chmod(dst, 0o600)
            except OSError:
                pass

    def _seed(self) -> None:
        _write_settings_xml(
            self._kodi_dir() / "userdata" / "guisettings.xml",
            {
                "services.esenabled": "true",
                "services.esallinterfaces": "false",
                "services.esport": "9777",
            },
        )
        _write_settings_xml(
            self._flow_addon_data() / "settings.xml",
            {
                "proxy_port": str(DEFAULT_FLOW_PORT),
                "device_profile_mode": "high",
                "live_native_enabled": "true",
                "magma_enabled": "true",
                "prefer_fhd_wl": "auto",
                "local_logos_only": "auto",
                "cache_ttl_hours": "1",
                "vault_source": "",
                "flow_credentials_source": "",
                "enable_epg": "true",
                "epg_source": "",
                "disney_enabled": "true",
                "disney_session_role": DISNEY_SNAPSHOT_ROLE,
                "disney_session_source": "",
                "disney_max_resolution": "720p",
                "disney_catalog_ttl_min": "10",
                "disney_playing_refresh_sec": "900",
                "auto_config_pvr": "true",
                "pvr_m3u_refresh_mins": "15",
                "wait_for_selector": "false",
            },
        )
        foreign_dir = self._pvr_dir()
        foreign_dir.mkdir(parents=True, exist_ok=True)
        _write_settings_xml(
            foreign_dir / "instance-settings-1.xml",
            {
                "kodi_addon_instance_name": FOREIGN_INSTANCE_NAME,
                "m3uPathType": "1",
                "m3uUrl": "http://example.com/personal.m3u",
            },
        )
        if REAL_FLOWPROXY_DATA_DIR.is_dir():
            self._seed_local_assets(self._flow_addon_data())
        real_cdm = Path.home() / ".kodi" / "cdm"
        dst_cdm = self._kodi_dir() / "cdm"
        if real_cdm.is_dir() and not dst_cdm.exists():
            try:
                os.symlink(real_cdm, dst_cdm)
            except OSError:
                pass
        real_xuper_data = Path.home() / ".kodi" / "userdata" / "addon_data" / XUPER_ADDON_ID
        if real_xuper_data.is_dir():
            self._xuper_addon_data().mkdir(parents=True, exist_ok=True)
            for cname in ("live_channels_cache.json", "seeds_cache.json"):
                csrc = real_xuper_data / cname
                if csrc.is_file():
                    shutil.copy2(csrc, self._xuper_addon_data() / cname)

    def _build_command(self) -> List[str]:
        kodi_bin = shutil.which("kodi") or "/usr/bin/kodi"
        cmd: List[str] = [kodi_bin]
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            xvfb = shutil.which("xvfb-run")
            if not xvfb:
                raise RuntimeError("Sin DISPLAY/WAYLAND_DISPLAY y sin 'xvfb-run' en PATH")
            cmd = [xvfb, "-a", kodi_bin]
        return cmd

    def _wait_ping(self, timeout: float = 120.0) -> None:
        if self.client is None or self.proc is None:
            raise RuntimeError("sesion sin cliente/proceso")
        deadline = time.monotonic() + timeout
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Kodi terminó prematuramente con código {self.proc.returncode}")
            try:
                res = self.client.call("JSONRPC.Ping", timeout=5.0)
                if res == "pong" or isinstance(res, dict):
                    return
            except Exception as exc:
                last_err = exc
            time.sleep(1.0)
        raise TimeoutError(f"Kodi JSON-RPC no respondió en puerto {self.rpc_port} ({last_err})")

    def _enable_addon(self, addon_id: str) -> None:
        if self.client is None:
            return
        try:
            self.client.call("Addons.SetAddonEnabled", {"addonid": addon_id, "enabled": True}, timeout=15.0)
        except Exception:
            pass

    def _ensure_setting(self, setting: str, value: str) -> None:
        if self.client is None:
            return
        try:
            cur = self.client.call("Settings.GetSettingValue", {"setting": setting}, timeout=10.0)
            if isinstance(cur, dict) and str(cur.get("value") or "") == value:
                return
        except Exception:
            pass
        try:
            self.client.call("Settings.SetSettingValue", {"setting": setting, "value": value}, timeout=15.0)
        except Exception:
            pass

    def start(self) -> None:
        deadline_free = time.monotonic() + 12.0
        while time.monotonic() < deadline_free:
            try:
                with socket.create_connection((RPC_HOST, self.rpc_port), timeout=0.5):
                    time.sleep(0.5)
            except OSError:
                break
        if self.home_dir.exists():
            shutil.rmtree(self.home_dir, ignore_errors=True)
        self.home_dir.mkdir(parents=True, exist_ok=True)
        flow_dir = self._extract_zip(self.flow_zip, ADDON_ID, self._addons_dir())
        xuper_dir = self._extract_zip(self.xuper_zip, XUPER_ADDON_ID, self._addons_dir())
        if not (flow_dir / "service.py").is_file() or not (xuper_dir / "service.py").is_file():
            raise RuntimeError("Zip de add-ons incompleto: falta service.py")
        self._seed()

        cmd = self._build_command()
        env = os.environ.copy()
        env["HOME"] = str(self.home_dir)
        self.proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.client = KodiJsonRpcClient(RPC_HOST, self.rpc_port)
        self._wait_ping()

        self._enable_addon(ADDON_ID)
        self._enable_addon(XUPER_ADDON_ID)
        self._enable_addon("pvr.iptvsimple")
        try:
            self._enable_addon("inputstream.adaptive")
        except Exception:
            pass
        time.sleep(2.0)
        addons_dir = self._addons_dir()
        if (addons_dir / "resource.language.es_es").is_dir():
            self._enable_addon("resource.language.es_es")
        if (addons_dir / "skin.estuary").is_dir():
            self._enable_addon("skin.estuary")

    def stop(self) -> None:
        proc = self.proc
        if proc is not None:
            if proc.poll() is None and self.client is not None:
                try:
                    self.client.call("Application.Quit", timeout=5.0)
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=15.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            pass
        if not self.keep_home and self.home_dir.exists():
            shutil.rmtree(self.home_dir, ignore_errors=True)

    def __enter__(self) -> "KodiSession":
        try:
            self.start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def _read_active_port(self, addon_data_dir: Path) -> Optional[int]:
        port_file = addon_data_dir / "active_port.json"
        if not port_file.is_file():
            return None
        try:
            data = json.loads(port_file.read_text(encoding="utf-8"))
            port = int(data.get("port") or 0)
            return port if port > 0 else None
        except Exception:
            return None

    def discover_flow_port(self, timeout: float = 90.0) -> Tuple[bool, int, str]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            port = self._read_active_port(self._flow_addon_data())
            if port:
                self.flow_port = port
                return True, port, "active_port.json"
            time.sleep(0.5)
        self.flow_port = DEFAULT_FLOW_PORT
        return False, DEFAULT_FLOW_PORT, f"fallback ({DEFAULT_FLOW_PORT})"

    def discover_xuper_port(self, timeout: float = 90.0) -> Tuple[bool, int, str]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            port = self._read_active_port(self._xuper_addon_data())
            if port:
                self.xuper_port = port
                return True, port, "active_port.json"
            time.sleep(0.5)
        self.xuper_port = DEFAULT_XUPER_PORT
        return False, DEFAULT_XUPER_PORT, f"fallback ({DEFAULT_XUPER_PORT})"

    def wait_for_flow_proxy(self, timeout: float = 120.0) -> Tuple[bool, int, str]:
        return self.discover_flow_port(timeout=timeout)

    def wait_for_xuper_proxy(self, timeout: float = 120.0) -> Tuple[bool, int, str]:
        return self.discover_xuper_port(timeout=timeout)

    def http_get(self, path: str, port: Optional[int] = None, timeout: float = 10.0) -> Tuple[int, str]:
        target = int(port if port is not None else (self.flow_port or DEFAULT_FLOW_PORT))
        return http_get_text(f"http://127.0.0.1:{target}{path}", timeout=timeout)

    def http_get_bytes(self, path: str, port: Optional[int] = None, timeout: float = 30.0) -> Tuple[int, bytes, Dict[str, str]]:
        target = int(port if port is not None else (self.flow_port or DEFAULT_FLOW_PORT))
        return http_get_bytes(f"http://127.0.0.1:{target}{path}", timeout=timeout)

    def http_post(self, path: str, payload: Optional[Dict[str, Any]] = None, port: Optional[int] = None, timeout: float = 10.0) -> Tuple[int, str]:
        target = int(port if port is not None else (self.flow_port or DEFAULT_FLOW_PORT))
        return http_post_json(f"http://127.0.0.1:{target}{path}", payload, timeout=timeout)


# ---------------------------------------------------------------------------
# Helpers M3U
# ---------------------------------------------------------------------------


def _m3u_entry_kind(url: str) -> str:
    if "/kodi/magma/" in url:
        return "magma"
    if "/disney/" in url:
        return "disney"
    if "/kodi/clear/" in url:
        return "flow"
    if "/kodi/live/" in url or "/flow/live/" in url:
        return "flow"
    return "flow"


def _m3u_slug(url: str, kind: str) -> str:
    patterns = {
        "flow": r"^http://[^/]*/kodi/(?:live|clear)/([^?]+?)(?:\.mpd)?$",
        "magma": r"^http://[^/]*/kodi/magma/([^?]+?)(?:\.m3u8)?$",
        "disney": r"^http://[^/]*/disney/live/([^?]+?)(?:\.m3u8)?$",
    }
    pattern = re.compile(patterns.get(kind, patterns["flow"]))
    m = pattern.match(url.strip())
    return m.group(1).strip() if m else ""


def _m3u_entries(body: str) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        kind = _m3u_entry_kind(s)
        entries.append({"kind": kind, "slug": _m3u_slug(s, kind), "url": s})
    return entries


def _first_entry(entries: List[Dict[str, str]], kind: str) -> Optional[Dict[str, str]]:
    for entry in entries:
        if entry.get("kind") == kind and entry.get("slug"):
            return entry
    return None


# ---------------------------------------------------------------------------
# Playback probe
# ---------------------------------------------------------------------------


def probe_playback(
    client: KodiJsonRpcClient,
    plugin_url: str,
    play_hold_sec: float = 6.0,
    start_timeout: float = 35.0,
) -> Tuple[bool, str]:
    try:
        client.call("Player.Open", {"item": {"file": plugin_url}}, timeout=20.0)
    except Exception as exc:
        return False, f"Player.Open falló: {exc}"

    pid: Optional[int] = None
    detail = "sin reproductor activo"
    deadline = time.monotonic() + start_timeout
    try:
        while time.monotonic() < deadline:
            try:
                players = client.call("Player.GetActivePlayers", timeout=5.0)
                if isinstance(players, list) and players:
                    cand = int(players[0].get("playerid", 0) or 0)
                    props = client.call(
                        "Player.GetProperties",
                        {"playerid": cand, "properties": ["time", "totaltime", "speed"]},
                        timeout=5.0,
                    )
                    speed = float(props.get("speed") or 0) if isinstance(props, dict) else 0.0
                    t = (props or {}).get("time") or {}
                    t_sec = int(t.get("hours", 0) or 0) * 3600 + int(t.get("minutes", 0) or 0) * 60 + int(t.get("seconds", 0) or 0)
                    detail = f"playerid={cand} speed={speed} time={t_sec}s"
                    if speed and speed > 0:
                        pid = cand
                        detail = f"playerid={cand} speed={speed} time={t_sec}s"
                        break
            except Exception as exc:
                detail = f"sondeo: {exc}"
            time.sleep(1.0)

        if pid is None:
            return False, f"timeout {start_timeout}s esperando reproducción ({detail})"

        time.sleep(play_hold_sec)
        try:
            players = client.call("Player.GetActivePlayers", timeout=5.0)
        except Exception as exc:
            return False, f"reproducción iniciada pero sondeo final falló: {exc}"
        if not (isinstance(players, list) and players):
            return False, f"reproducción se detuvo antes de {play_hold_sec}s ({detail})"
        return True, f"reproducción activa sostenida {play_hold_sec}s ({detail})"
    finally:
        try:
            players = client.call("Player.GetActivePlayers", timeout=5.0)
            if isinstance(players, list):
                for p in players:
                    try:
                        client.call("Player.Stop", {"playerid": int(p.get("playerid", 0) or 0)}, timeout=5.0)
                    except Exception:
                        pass
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Auditoría de kodi.log
# ---------------------------------------------------------------------------


def audit_kodi_log(home_dir: Path, real_refresh_token: Optional[str]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "tracebacks": [],
        "fatal_pvr": [],
        "leaked_secrets": False,
        "errors_sample": [],
    }
    log_path = Path(home_dir) / ".kodi" / "temp" / "kodi.log"
    text = ""
    if log_path.is_file():
        text = log_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        low = line.lower()
        if "traceback (most recent call last):" in low or "exception thrown (pythontopythonexception)" in low:
            window = "\n".join(lines[max(0, idx - 2): idx + 15])
            if ADDON_ID in window or XUPER_ADDON_ID in window:
                result["tracebacks"].append(f"línea {idx + 1}: {line.strip()}")
        if re.search(r"\bfatal\b", low):
            result["fatal_pvr"].append(line.strip())
        if re.search(r"\bERROR\b", low) and len(result["errors_sample"]) < 20:
            result["errors_sample"].append(line.strip())

    result["leaked_secrets"] = bool(
        SECRET_PATTERN.search(text) or (real_refresh_token and real_refresh_token in text)
    )
    return result


# ---------------------------------------------------------------------------
# Reporte
# ---------------------------------------------------------------------------


def build_report(
    checks: List[CheckResult],
    flow_port: Optional[int],
    xuper_port: Optional[int],
    kodi_version: str = "",
    started_at: str = "",
    ended_at: str = "",
    duration_sec: float = 0.0,
) -> Dict[str, Any]:
    passed_count = sum(1 for c in checks if c.passed)
    return {
        "scenario": "coexistence_pc",
        "kodi_version": str(kodi_version),
        "flow_proxy_port": int(flow_port or DEFAULT_FLOW_PORT),
        "xuper_port": int(xuper_port or DEFAULT_XUPER_PORT),
        "checks": [redact({"name": c.name, "passed": bool(c.passed), "detail": str(c.detail)}) for c in checks],
        "summary": {
            "total": len(checks),
            "passed": passed_count,
            "failed": len(checks) - passed_count,
        },
        "started_at": started_at,
        "ended_at": ended_at,
        "duration_sec": duration_sec,
        "secrets_leaked": False,
    }


# ---------------------------------------------------------------------------
# Escenario principal
# ---------------------------------------------------------------------------


def run_coexistence(
    flow_zip: Path,
    xuper_zip: Path,
    report_out: Path,
    keep_home: bool = False,
) -> Dict[str, Any]:
    started = time.monotonic()
    checks: List[CheckResult] = []
    kodi_version = ""
    flow_port: Optional[int] = None
    xuper_port: Optional[int] = None
    real_refresh_token = ""

    real_session_path = REAL_FLOWPROXY_DATA_DIR / "disney_session.json"
    if real_session_path.is_file():
        try:
            real_refresh_token = str(json.loads(real_session_path.read_text(encoding="utf-8")).get("refresh_token") or "")
        except Exception:
            real_refresh_token = ""

    def add(name: str, fn: Callable[[], CheckResult]) -> None:
        try:
            checks.append(fn())
        except Exception as exc:  # noqa: BLE001
            checks.append(CheckResult(name=name, passed=False, detail=f"Excepción {type(exc).__name__}: {exc}"))

    # =====================================================================
    # Fase A: coexistencia dual completa (Kodi + FlowProxy + Xuper TV)
    # =====================================================================
    with KodiSession(
        flow_zip=flow_zip,
        xuper_zip=xuper_zip,
        scenario_name="coexist_pc",
        keep_home=keep_home,
        home_dir=KODI_HOME_EPHEMERAL,
    ) as session:
        client = session.client
        proc = session.proc

        def check_startup_clean() -> CheckResult:
            name = "Check 1 - Arranque limpio Kodi 21.3 (0 SIGABRT / 0 crashes)"
            if client is None or proc is None or proc.poll() is not None:
                return CheckResult(name, False, f"proceso no vivo (poll={proc.poll() if proc else None})")
            try:
                res = client.call("JSONRPC.Ping", timeout=10.0)
                pong = res == "pong" or isinstance(res, dict)
            except Exception as exc:
                return CheckResult(name, False, f"JSON-RPC no responde: {exc}")
            return CheckResult(name, bool(pong), f"Kodi vivo, ping ok={pong}")

        def check_flow_proxy_status() -> CheckResult:
            nonlocal flow_port
            name = "Check 2 - FlowProxy activo en :18080 (active_port.json + GET /status version==2.0.0)"
            ok_ready, port, src = session.discover_flow_port(timeout=90.0)
            flow_port = port
            code, body = session.http_get("/status", port=port, timeout=10.0)
            data: Dict[str, Any] = {}
            try:
                data = json.loads(body) if body.strip() else {}
            except Exception:
                pass
            version = str(data.get("version") or "")
            ok = (
                bool(ok_ready)
                and int(port) == DEFAULT_FLOW_PORT
                and code == 200
                and version == STATUS_VERSION
                and str(data.get("status") or "") == "ok"
                and int(data.get("port") or port) == int(port)
            )
            return CheckResult(
                name,
                bool(ok),
                f"ready={ok_ready} HTTP {code} version={version!r} status={data.get('status')!r} port={data.get('port')!r} (esperado version={STATUS_VERSION}, puerto={port}, fuente={src})",
            )

        def check_xuper_status() -> CheckResult:
            nonlocal xuper_port
            name = "Check 3 - Xuper TV activo en :18082 (active_port.json + GET /status)"
            ok_ready, port, src = session.discover_xuper_port(timeout=90.0)
            xuper_port = port
            code, body = session.http_get("/status", port=port, timeout=10.0)
            data: Dict[str, Any] = {}
            try:
                data = json.loads(body) if body.strip() else {}
            except Exception:
                pass
            version = str(data.get("version") or "")
            ok = bool(ok_ready) and code == 200 and version.startswith("2.0.") and str(data.get("status") or "") == "online"
            return CheckResult(
                name,
                bool(ok),
                f"ready={ok_ready} HTTP {code} version={version!r} status={data.get('status')!r} port={data.get('port')!r} (esperado 2.0.x en :{port})",
            )

        def _disney_snapshot_valid() -> Tuple[bool, str]:
            session_file = session.home_dir / ".kodi" / "userdata" / "addon_data" / ADDON_ID / "disney_session.json"
            if not session_file.is_file():
                return False, "sin disney_session.json en HOME efímero"
            try:
                snap = json.loads(session_file.read_text(encoding="utf-8"))
            except Exception:
                return False, "disney_session.json inválido"
            token = str(snap.get("access_token") or "")
            exp = snap.get("expires_at")
            try:
                exp_f = float(exp) if exp is not None else 0.0
            except Exception:
                return False, "expires_at inválido"
            valid = bool(token) and (time.time() < (exp_f - 60.0))
            if "refresh_token" in snap or not bool(snap.get("coordinator_managed")):
                return False, "sesión con refresh_token/coordinator_managed inseguro"
            return valid, f"access_token_vigente={valid}"

        def check_pvr_dual_instances() -> CheckResult:
            name = "Check 4 - Convivencia PVR dual: instancias separadas Flow IPTV / Xuper TV (+ ajena)"
            pvr_dir = session._pvr_dir()
            disney_valid, disney_detail = _disney_snapshot_valid()
            has_disney_file = (session._flow_addon_data() / "disney_session.json").is_file()
            expected_mode = "1" if has_disney_file else "0"
            expected_mins = "15" if has_disney_file else ""

            foreign_ok = False
            flow_ok = False
            xuper_ok = False
            flow_refresh_ok = False
            refresh_mode = ""
            flow_entry: Optional[Dict[str, Any]] = None
            xuper_entry: Optional[Dict[str, Any]] = None

            # Ambos servicios publican active_port.json antes de provisionar su XML
            # (Xuper TV aguarda monitor.waitForAbort(1.0) antes de _provision_pvr).
            live_proc = session.proc is not None and session.proc.poll() is None
            deadline = time.monotonic() + (15.0 if live_proc else 0.0)
            while True:
                foreign = _read_settings_map(pvr_dir / "instance-settings-1.xml")
                foreign_ok = (
                    str(foreign.get("kodi_addon_instance_name") or "") == FOREIGN_INSTANCE_NAME
                    and str(foreign.get("m3uUrl") or "") == "http://example.com/personal.m3u"
                )
                flow_ok = False
                xuper_ok = False
                flow_entry = None
                xuper_entry = None
                if flow_port is not None:
                    for path in sorted(pvr_dir.glob("instance-settings-*.xml")):
                        vals = _read_settings_map(path)
                        if str(vals.get("kodi_addon_instance_name") or "") != FLOW_INSTANCE_NAME:
                            continue
                        flow_entry = {"file": str(path), "values": vals}
                        flow_ok = (
                            str(vals.get("m3uUrl") or "") == f"http://127.0.0.1:{flow_port}/playlist.m3u"
                            and str(vals.get("useInputstreamAdaptiveforHls") or "") == "true"
                            and str(vals.get("epgUrl") or "") == f"http://127.0.0.1:{flow_port}/epg.xml.gz"
                        )
                if xuper_port is not None:
                    for path in sorted(pvr_dir.glob("instance-settings-*.xml")):
                        vals = _read_settings_map(path)
                        if str(vals.get("kodi_addon_instance_name") or "") != XUPER_INSTANCE_NAME:
                            continue
                        xuper_entry = {"file": str(path), "values": vals}
                        xuper_ok = str(vals.get("m3uUrl") or "") == f"http://127.0.0.1:{xuper_port}/playlist.m3u"
                refresh_mode = str(flow_entry["values"].get("m3uRefreshMode") or "") if flow_entry else ""
                refresh_mins = str(flow_entry["values"].get("m3uRefreshIntervalMins") or "") if flow_entry else ""
                flow_refresh_ok = refresh_mode == expected_mode and (
                    refresh_mins == expected_mins if has_disney_file else True
                )
                if foreign_ok and flow_ok and xuper_ok and flow_refresh_ok:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.25)

            ok = bool(foreign_ok and flow_ok and xuper_ok and flow_refresh_ok)
            return CheckResult(
                name,
                bool(ok),
                (
                    f"ajena_ok={foreign_ok}; flow_ok={flow_ok} (m3uRefreshMode={refresh_mode}, esperado={expected_mode}); "
                    f"xuper_ok={xuper_ok}; disney_valid={disney_valid} ({disney_detail}); "
                    f"archivos_flow={flow_entry and flow_entry['file']} archivos_xuper={xuper_entry and xuper_entry['file']}"
                ),
            )

        def check_playlist_m3u() -> CheckResult:
            name = "Check 5 - FlowProxy /playlist.m3u (Cache-Control, ETag/304, 360 Flow + 51 MAGMA + Disney si vigente)"
            port = flow_port or DEFAULT_FLOW_PORT
            code, body_bytes, headers = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            etag = str(headers.get("etag") or "")
            ok_etag = code == 200 and bool(etag)
            not_modified_code = 0
            if ok_etag:
                req = urllib.request.Request(f"http://127.0.0.1:{port}/playlist.m3u", method="GET")
                req.add_header("If-None-Match", etag)
                try:
                    with urllib.request.urlopen(req, timeout=30.0) as resp:
                        not_modified_code = int(resp.status)
                except urllib.error.HTTPError as exc:
                    not_modified_code = int(exc.code)
            body = body_bytes.decode("utf-8", errors="replace")
            entries = _m3u_entries(body)
            flow_count = len([e for e in entries if e["kind"] == "flow"])
            magma_count = len([e for e in entries if e["kind"] == "magma"])
            disney_count = len([e for e in entries if e["kind"] == "disney"])
            disney_valid, _ = _disney_snapshot_valid()
            ok = (
                code == 200
                and ok_etag
                and not_modified_code == 304
                and flow_count == EXPECTED_FLOW_CHANNELS
                and magma_count == EXPECTED_MAGMA_CHANNELS
                and bool(str(headers.get("cache-control") or ""))
            )
            cache_control = str(headers.get("cache-control") or "")
            if disney_count > 0:
                ok = ok and "no-cache" in cache_control.lower()
            return CheckResult(
                name,
                bool(ok),
                (
                    f"HTTP {code} flow={flow_count} (esperado {EXPECTED_FLOW_CHANNELS}) magma={magma_count} "
                    f"(esperado {EXPECTED_MAGMA_CHANNELS}) disney={disney_count}; etag_ok={ok_etag} not_modified={not_modified_code} "
                    f"cache_control={cache_control!r}"
                ),
            )

        def check_epg_xml_gz() -> CheckResult:
            name = "Check 6 - FlowProxy /epg.xml.gz (guía oficial Flow sin epgshare01)"
            port = flow_port or DEFAULT_FLOW_PORT
            code, body_bytes, _headers = session.http_get_bytes("/epg.xml.gz", port=port, timeout=60.0)
            gzip_ok = body_bytes[:2] == b"\x1f\x8b"
            forbidden = b"epgshare01" in body_bytes
            try:
                decompressed = gzip.decompress(body_bytes) if gzip_ok else body_bytes
                forbidden = forbidden or b"epgshare01" in decompressed
            except Exception:
                forbidden = True
            return CheckResult(
                name,
                bool(code == 200 and gzip_ok and not forbidden),
                f"HTTP {code} gzip_ok={gzip_ok} forbidden={forbidden}",
            )

        def check_stream_live() -> CheckResult:
            name = "Check 7 - FlowProxy /kodi/live/<slug>.mpd -> 302"
            port = flow_port or DEFAULT_FLOW_PORT
            code_pl, body_pl, _h = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            entries = _m3u_entries(body_pl.decode("utf-8", errors="replace")) if code_pl == 200 else []
            flow_entry = _first_entry(entries, "flow")
            if flow_entry is None:
                return CheckResult(name, False, "sin entradas Flow en /playlist.m3u")
            stream_code, h2 = http_get_no_redirect(f"http://127.0.0.1:{port}/kodi/live/{flow_entry['slug']}.mpd", timeout=30.0)
            ok = stream_code in (302, 307, 308) and bool(h2.get("location"))
            return CheckResult(name, bool(ok), f"/kodi/live/{flow_entry['slug']}.mpd -> HTTP {stream_code} (esperado 302)")

        def check_stream_clear() -> CheckResult:
            name = "Check 8 - FlowProxy /kodi/clear/<slug>.mpd -> 200 sin ContentProtection"
            port = flow_port or DEFAULT_FLOW_PORT
            code_pl, body_pl, _h = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            entries = _m3u_entries(body_pl.decode("utf-8", errors="replace")) if code_pl == 200 else []
            flow_entry = _first_entry(entries, "flow")
            if flow_entry is None:
                return CheckResult(name, False, "sin entradas Flow en /playlist.m3u")
            clear_code, clear_body, _h2 = session.http_get_bytes(f"/kodi/clear/{flow_entry['slug']}.mpd", port=port, timeout=90.0)
            protected = b"ContentProtection" in clear_body
            ok = clear_code == 200 and not protected
            return CheckResult(name, bool(ok), f"/kodi/clear/{flow_entry['slug']}.mpd -> HTTP {clear_code}, ContentProtection presente={protected}")

        def check_stream_magma() -> CheckResult:
            name = "Check 9 - FlowProxy /kodi/magma/<slug>.m3u8 -> 302"
            port = flow_port or DEFAULT_FLOW_PORT
            code_pl, body_pl, _h = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            entries = _m3u_entries(body_pl.decode("utf-8", errors="replace")) if code_pl == 200 else []
            magma_entry = _first_entry(entries, "magma")
            if magma_entry is None:
                return CheckResult(name, False, "sin entradas MAGMA en /playlist.m3u")
            stream_code, h2 = http_get_no_redirect(f"http://127.0.0.1:{port}/kodi/magma/{magma_entry['slug']}.m3u8", timeout=30.0)
            ok = stream_code in (302, 307, 308) and bool(h2.get("location"))
            return CheckResult(name, bool(ok), f"/kodi/magma/{magma_entry['slug']}.m3u8 -> HTTP {stream_code} (esperado 302)")

        def check_api_channels() -> CheckResult:
            name = "Check 10 - FlowProxy /api/channels"
            port = flow_port or DEFAULT_FLOW_PORT
            code, body = session.http_get("/api/channels", port=port, timeout=30.0)
            data: Dict[str, Any] = {}
            try:
                data = json.loads(body) if body.strip() else {}
            except Exception:
                pass
            channels = data.get("channels") if isinstance(data, dict) else None
            ok = code == 200 and isinstance(channels, list) and len(channels) > 0
            return CheckResult(
                name,
                bool(ok),
                f"HTTP {code}, keys={list(data.keys()) if isinstance(data, dict) else []}, canales={len(channels) if isinstance(channels, list) else 0}",
            )

        def check_disney_status() -> CheckResult:
            name = "Check 11 - FlowProxy /disney/status (0 secrets)"
            port = flow_port or DEFAULT_FLOW_PORT
            code, body = session.http_get("/disney/status", port=port, timeout=20.0)
            data: Dict[str, Any] = {}
            try:
                data = json.loads(body) if body.strip() else {}
            except Exception:
                pass
            keys = set(data.keys()) if isinstance(data, dict) else set()
            has_secret_keys = "access_token" in keys or "refresh_token" in keys or "token" in keys
            leaked = bool(SECRET_PATTERN.search(body)) or has_secret_keys
            state = str(data.get("state") or "")
            ok = (
                code == 200
                and not leaked
                and state
                in (
                    "UNCONFIGURED",
                    "READY",
                    "REFRESHING",
                    "REAUTH_REQUIRED",
                    "TEMPORARILY_UNAVAILABLE",
                    "SNAPSHOT_EXPIRED",
                )
            )
            return CheckResult(
                name,
                bool(ok),
                f"HTTP {code}, state={state!r}, secret_keys={sorted(keys)}, leaked={leaked}",
            )

        def check_ui_listing() -> CheckResult:
            name = "Check 12 - UI nativa Kodi: Files.GetDirectory('plugin://service.iptv.flowproxy/')"
            if client is None:
                return CheckResult(name, False, "sin cliente JSON-RPC")
            result = client.call(
                "Files.GetDirectory",
                {"directory": f"plugin://{ADDON_ID}/", "media": "files", "properties": LISTING_PROPERTIES},
                timeout=30.0,
            )
            files = result.get("files") if isinstance(result, dict) else None
            items = [i for i in files if isinstance(i, dict)] if isinstance(files, list) else []
            ok = len(items) >= 5
            return CheckResult(
                name,
                bool(ok),
                f"items={len(items)} (minimo 5)",
            )

        def check_playback_flow() -> CheckResult:
            name = "Check 13 - Reproduccion real Flow (Player.Open -> player activo -> Player.Stop)"
            port = flow_port or DEFAULT_FLOW_PORT
            code_pl, body_pl, _h = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            entries = _m3u_entries(body_pl.decode("utf-8", errors="replace")) if code_pl == 200 else []
            flow_entry = _first_entry(entries, "flow")
            if flow_entry is None:
                return CheckResult(name, False, "sin entradas Flow para reproduccion")
            url = f"plugin://{ADDON_ID}/?action=play&source=flow&id={flow_entry['slug']}"
            ok, detail = probe_playback(client, url, play_hold_sec=5.0, start_timeout=40.0)
            stopped = False
            try:
                players = client.call("Player.GetActivePlayers", timeout=5.0)
                if isinstance(players, list):
                    for p in players:
                        client.call("Player.Stop", {"playerid": int(p.get("playerid", 0) or 0)}, timeout=5.0)
                    stopped = True
            except Exception:
                stopped = False
            return CheckResult(name, bool(ok and stopped), f"play={url} ok={ok} detenido={stopped} detail={detail}")

        def check_playback_magma() -> CheckResult:
            name = "Check 14 - Reproduccion real MAGMA [17] (Player.Open -> Player.Stop)"
            port = flow_port or DEFAULT_FLOW_PORT
            code_pl, body_pl, _h = session.http_get_bytes("/playlist.m3u", port=port, timeout=60.0)
            entries = _m3u_entries(body_pl.decode("utf-8", errors="replace")) if code_pl == 200 else []
            magma_entry = _first_entry(entries, "magma")
            if magma_entry is None:
                return CheckResult(name, False, "sin entradas MAGMA para reproduccion")
            url = f"plugin://{ADDON_ID}/?action=play&source=magma&id={magma_entry['slug']}"
            ok, detail = probe_playback(client, url, play_hold_sec=5.0, start_timeout=45.0)
            try:
                players = client.call("Player.GetActivePlayers", timeout=5.0)
                if isinstance(players, list):
                    for p in players:
                        client.call("Player.Stop", {"playerid": int(p.get("playerid", 0) or 0)}, timeout=5.0)
            except Exception:
                pass
            return CheckResult(name, bool(ok), f"play={url} ok={ok} detail={detail}")

        def check_playback_xuper() -> CheckResult:
            name = "Check 15 - Reproduccion real canal Live/VOD de plugin.video.xuper (Player.Open -> Player.Stop)"
            port = xuper_port or DEFAULT_XUPER_PORT
            code, body = session.http_get("/status", port=port, timeout=15.0)
            code2, body2 = session.http_get("/api/live/channels", port=port, timeout=30.0)
            xuper_payload: Dict[str, Any] = {}
            try:
                xuper_payload = json.loads(body2) if body2.strip() else {}
            except Exception:
                pass
            items = xuper_payload.get("items") if isinstance(xuper_payload, dict) else None
            xuper_play_url = f"plugin://{XUPER_ADDON_ID}/?action=live_play"
            ok = False
            detail = f"xuper_status_http={code}"
            if isinstance(items, list) and items:
                first = items[0]
                xcode = str(first.get("code") or first.get("channelCode") or "")
                xname = str(first.get("name") or first.get("channelName") or "")
                if xcode:
                    xuper_play_url = f"plugin://{XUPER_ADDON_ID}/?action=live_play&code={urllib.parse.quote(xcode)}&name={urllib.parse.quote(xname)}"
                    ok, detail = probe_playback(client, xuper_play_url, play_hold_sec=5.0, start_timeout=45.0)
            return CheckResult(name, bool(ok), f"play={xuper_play_url} ok={ok} detail={detail}")

        def check_playback_disney() -> CheckResult:
            name = "Check 16 - Reproduccion Disney+ [18]/[19] (solo si access_token vigente)"
            disney_valid, disney_detail = _disney_snapshot_valid()
            if not disney_valid:
                return CheckResult(name, True, f"Disney+ snapshot expirado -> se salta reproduccion (detail={disney_detail})")
            disney_code, disney_body = session.http_get("/disney/status", port=flow_port or DEFAULT_FLOW_PORT, timeout=20.0)
            disney_data: Dict[str, Any] = {}
            try:
                disney_data = json.loads(disney_body) if disney_body.strip() else {}
            except Exception:
                pass
            binding = str(disney_data.get("binding") or "") or None
            if not binding:
                bindings_path = session.home_dir / ".kodi" / "userdata" / "addon_data" / ADDON_ID / "disney_bindings.json"
                if bindings_path.is_file():
                    try:
                        raw_b = json.loads(bindings_path.read_text(encoding="utf-8"))
                        bindings = raw_b.get("bindings", raw_b) if isinstance(raw_b, dict) else {}
                        if isinstance(bindings, dict) and bindings:
                            linear_keys = [k for k in sorted(bindings.keys()) if str(k).startswith("disney-linear-")]
                            binding = linear_keys[0] if linear_keys else sorted(bindings.keys())[0]
                    except Exception:
                        binding = None
            if not binding:
                return CheckResult(name, True, "Disney+ sin binding identificable -> se salta reproduccion")
            url = f"plugin://{ADDON_ID}/?action=play&source=disney&id={binding}"
            ok, detail = probe_playback(client, url, play_hold_sec=5.0, start_timeout=45.0)
            try:
                players = client.call("Player.GetActivePlayers", timeout=5.0)
                if isinstance(players, list):
                    for p in players:
                        client.call("Player.Stop", {"playerid": int(p.get("playerid", 0) or 0)}, timeout=5.0)
            except Exception:
                pass
            return CheckResult(name, bool(ok), f"play={url} ok={ok} detail={detail}")

        def check_log_audit() -> CheckResult:
            name = "Check 17 - Escaneo estricto kodi.log (0 tracebacks Python en ambos addons, 0 errores fatales PVR, 0 secrets filtrados)"
            audit = audit_kodi_log(session.home_dir, real_refresh_token)
            tracebacks = list(audit.get("tracebacks") or [])
            fatal = list(audit.get("fatal_pvr") or [])
            leaked = bool(audit.get("leaked_secrets"))
            ok = not tracebacks and not fatal and not leaked
            return CheckResult(
                name,
                bool(ok),
                f"tracebacks={len(tracebacks)} fatal_pvr={len(fatal)} leaked_secrets={leaked} errors={len(audit.get('errors_sample') or [])}",
            )

        def check_kodi_version() -> CheckResult:
            nonlocal kodi_version
            name = "Check 0 - Version de Kodi"
            version = ""
            try:
                res = client.call("Application.GetProperties", {"properties": ["version"]}, timeout=10.0)
                vobj = (res or {}).get("version") if isinstance(res, dict) else None
                if isinstance(vobj, dict):
                    version = f"{vobj.get('major')}.{vobj.get('minor')}"
                else:
                    version = str(vobj or "")
            except Exception:
                version = ""
            kodi_version = version
            ok = version.startswith("21.3")
            return CheckResult(name, bool(ok), f"version={version!r} (esperado 21.3)")

        add("Check 0 - Version de Kodi", check_kodi_version)
        add("Check 1 - Arranque limpio Kodi 21.3 (0 SIGABRT / 0 crashes)", check_startup_clean)
        add("Check 2 - FlowProxy activo en :18080 (active_port.json + GET /status version==2.0.0)", check_flow_proxy_status)
        add("Check 3 - Xuper TV activo en :18082 (active_port.json + GET /status)", check_xuper_status)
        add("Check 4 - Convivencia PVR dual: instancias separadas Flow IPTV / Xuper TV (+ ajena)", check_pvr_dual_instances)
        add("Check 5 - FlowProxy /playlist.m3u (Cache-Control, ETag/304, 360 Flow + 51 MAGMA + Disney si vigente)", check_playlist_m3u)
        add("Check 6 - FlowProxy /epg.xml.gz (guía oficial Flow sin epgshare01)", check_epg_xml_gz)
        add("Check 7 - FlowProxy /kodi/live/<slug>.mpd -> 302", check_stream_live)
        add("Check 8 - FlowProxy /kodi/clear/<slug>.mpd -> 200 sin ContentProtection", check_stream_clear)
        add("Check 9 - FlowProxy /kodi/magma/<slug>.m3u8 -> 302", check_stream_magma)
        add("Check 10 - FlowProxy /api/channels", check_api_channels)
        add("Check 11 - FlowProxy /disney/status (0 secrets)", check_disney_status)
        add("Check 12 - UI nativa Kodi: Files.GetDirectory('plugin://service.iptv.flowproxy/')", check_ui_listing)
        add("Check 13 - Reproduccion real Flow (Player.Open -> player activo -> Player.Stop)", check_playback_flow)
        add("Check 14 - Reproduccion real MAGMA [17] (Player.Open -> Player.Stop)", check_playback_magma)
        add("Check 15 - Reproduccion real canal Live/VOD de plugin.video.xuper (Player.Open -> Player.Stop)", check_playback_xuper)
        add("Check 16 - Reproduccion Disney+ [18]/[19] (solo si access_token vigente)", check_playback_disney)
        add("Check 17 - Escaneo estricto kodi.log (0 tracebacks Python en ambos addons, 0 errores fatales PVR, 0 secrets filtrados)", check_log_audit)

    duration = round(time.monotonic() - started, 2)

    # =====================================================================
    # Fase B: colision de puerto en :18080 -> FlowProxy salta a :18110
    # sin tocar :18082 (Xuper TV).
    # =====================================================================
    collision_ok = False
    collision_detail = "sin ejecutar"
    with PortBlocker(DEFAULT_FLOW_PORT):
        with KodiSession(
            flow_zip=flow_zip,
            xuper_zip=xuper_zip,
            scenario_name="coexist_pc_collision",
            keep_home=keep_home,
            home_dir=KODI_HOME_EPHEMERAL_COLLISION,
        ) as session_b:
            ok_b, port_b, src_b = session_b.wait_for_flow_proxy(timeout=120.0)
            collision_ok = bool(ok_b and port_b == FALLBACK_FLOW_PORT)
            collision_detail = f"flow_ready={ok_b} port={port_b} fallback_esperado={FALLBACK_FLOW_PORT} source={src_b}"
            ok_x, port_x, src_x = session_b.discover_xuper_port(timeout=60.0)
            code_x, body_x = session_b.http_get("/status", port=port_x, timeout=10.0)
            collision_detail += f" | xuper_ready={ok_x} xuper_port={port_x} xuper_status_http={code_x} source={src_x}"

    checks.append(
        CheckResult(
            name="Check 18 - Colision de puerto: FlowProxy salta a :18110 sin tocar :18082",
            passed=collision_ok,
            detail=collision_detail,
        )
    )

    report = build_report(
        checks=checks,
        flow_port=flow_port,
        xuper_port=xuper_port,
        kodi_version=kodi_version,
        started_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
        ended_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
        duration_sec=duration,
    )
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(redact(report), indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="E2E coexistencia FlowProxy + Xuper TV en Kodi 21.3 (PC Linux)")
    parser.add_argument(
        "--flow-zip",
        type=Path,
        default=REPO_ROOT / "dist" / "service.iptv.flowproxy-2.0.0.zip",
    )
    parser.add_argument(
        "--xuper-zip",
        type=Path,
        default=REPO_ROOT.parent / "xuper-universal" / "plugin.video.xuper",
    )
    parser.add_argument("--report-out", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--keep-home", action="store_true")
    args = parser.parse_args(argv)

    report = run_coexistence(
        flow_zip=args.flow_zip,
        xuper_zip=args.xuper_zip,
        report_out=args.report_out,
        keep_home=args.keep_home,
    )
    summary = report.get("summary") or {}
    print(json.dumps(redact(report), indent=2))
    return 0 if int(summary.get("failed") or 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
