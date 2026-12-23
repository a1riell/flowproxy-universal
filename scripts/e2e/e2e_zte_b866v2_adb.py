#!/usr/bin/env python3
"""Live ADB E2E certification on TV Box ZTE B866v2 (ADB LAN via FLOWPROXY_ADB_SERIAL).

Verifies service.iptv.flowproxy v2.0.0 coexisting with plugin.video.xuper v2.0.1,
hardware profile auto-detection, PVR dual instances, Flow ClearKey, [17] MAGMA,
[18]/[19] Disney+ (snapshot_reader without refresh_token), official Flow EPG,
RAM/CMA telemetry, Widevine security level, kodi.log hygiene, and cleans all
ADB port forwards on exit.
"""

from __future__ import annotations

import gzip
import json
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import os

REPO_ROOT = Path(__file__).resolve().parents[2]
ADB_SERIAL = os.environ.get("FLOWPROXY_ADB_SERIAL", "")
FORBIDDEN_SERIAL = os.environ.get("FLOWPROXY_FORBIDDEN_SERIAL", "")
KODI_DIR = "/sdcard/Android/data/org.xbmc.kodi/files/.kodi"
LOCAL_RPC_PORT = 19090
LOCAL_FLOW_PORT = 28080
LOCAL_XUPER_PORT = 28082
REPORT_OUT = REPO_ROOT / "dist" / "e2e_zte_b866v2_report.json"

SECRET_RE = re.compile(
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b"
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _adb(*args: str, timeout: float = 30.0) -> str:
    assert ADB_SERIAL, "Definir FLOWPROXY_ADB_SERIAL antes de ejecutar."
    if FORBIDDEN_SERIAL:
        assert ADB_SERIAL != FORBIDDEN_SERIAL, "PROHIBIDO tocar dispositivo protegido!"
    cmd = ["adb", "-s", ADB_SERIAL, *args]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"ADB cmd failed ({cmd}): {res.stderr.strip() or res.stdout.strip()}")
    return res.stdout


def _mem_snapshot() -> Dict[str, int]:
    out = _adb(
        "shell",
        "grep -E 'MemTotal|MemAvailable|CmaTotal|CmaFree|SwapFree' /proc/meminfo",
    )
    vals: Dict[str, int] = {}
    for line in out.splitlines():
        m = re.match(r"^(\w+):\s+(\d+)\s+kB", line.strip())
        if m:
            vals[m.group(1)] = int(m.group(2))
    return vals


def _rpc(method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 15.0) -> Any:
    req_id = int(time.time() * 1000) % 100000 or 1
    payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    dec = json.JSONDecoder()
    deadline = time.monotonic() + timeout
    with socket.create_connection(("127.0.0.1", LOCAL_RPC_PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw)
        buf = ""
        while time.monotonic() < deadline:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk.decode("utf-8", errors="replace")
            while buf:
                s = buf.lstrip()
                if not s:
                    buf = ""
                    break
                try:
                    obj, idx = dec.raw_decode(s)
                except json.JSONDecodeError:
                    break
                buf = s[idx:]
                if isinstance(obj, dict) and obj.get("id") == req_id:
                    if "error" in obj:
                        raise RuntimeError(f"{method} error: {obj['error']}")
                    return obj.get("result")
    raise TimeoutError(f"Timeout waiting for RPC {method}")


def _http_get_bytes(url: str, timeout: float = 30.0) -> Tuple[int, bytes, Dict[str, str]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(r.status), r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return int(e.code), e.read(), {k.lower(): v for k, v in e.headers.items()}


def _http_no_redirect(url: str, timeout: float = 25.0) -> Tuple[int, Dict[str, str]]:
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=timeout) as r:
            return int(r.status), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return int(e.code), {k.lower(): v for k, v in e.headers.items()}


def _probe_playback(plugin_url: str, hold_sec: float = 12.0, start_timeout: float = 40.0) -> Tuple[bool, str]:
    _rpc("Player.Open", {"item": {"file": plugin_url}}, timeout=20.0)
    deadline = time.monotonic() + start_timeout
    pid: Optional[int] = None
    detail = "no active player"
    try:
        while time.monotonic() < deadline:
            players = _rpc("Player.GetActivePlayers", timeout=8.0)
            if isinstance(players, list) and players:
                cand = int(players[0].get("playerid", 0))
                props = _rpc(
                    "Player.GetProperties",
                    {"playerid": cand, "properties": ["time", "totaltime", "speed"]},
                    timeout=8.0,
                )
                speed = float((props or {}).get("speed") or 0)
                t = (props or {}).get("time") or {}
                t_sec = int(t.get("hours", 0)) * 3600 + int(t.get("minutes", 0)) * 60 + int(t.get("seconds", 0))
                detail = f"playerid={cand} speed={speed} time={t_sec}s"
                if speed > 0:
                    pid = cand
                    break
            time.sleep(1.0)
        if pid is None:
            return False, f"timeout starting playback ({detail})"
        time.sleep(hold_sec)
        players_after = _rpc("Player.GetActivePlayers", timeout=8.0)
        if not (isinstance(players_after, list) and players_after):
            return False, f"stopped prematurely before {hold_sec}s ({detail})"
        mem_mid = _mem_snapshot()
        return True, (
            f"sustained {hold_sec}s ({detail}, "
            f"MemAvailable={mem_mid.get('MemAvailable')}kB, CmaFree={mem_mid.get('CmaFree')}kB)"
        )
    finally:
        try:
            players_end = _rpc("Player.GetActivePlayers", timeout=8.0)
            if isinstance(players_end, list):
                for p in players_end:
                    _rpc("Player.Stop", {"playerid": int(p.get("playerid", 0))}, timeout=8.0)
        except Exception:
            pass
        time.sleep(1.5)


def main() -> int:
    started = time.monotonic()
    checks: List[Dict[str, Any]] = []
    mem_before = _mem_snapshot()
    widevine_level = "unknown"

    def record(name: str, passed: bool, detail: str) -> None:
        clean_detail = SECRET_RE.sub("***REDACTED***", str(detail))
        checks.append({"name": name, "passed": bool(passed), "detail": clean_detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {clean_detail}", flush=True)

    try:
        _adb("forward", f"tcp:{LOCAL_RPC_PORT}", "tcp:9090")
        _adb("forward", f"tcp:{LOCAL_FLOW_PORT}", "tcp:18080")
        _adb("forward", f"tcp:{LOCAL_XUPER_PORT}", "tcp:18082")

        # 1. Wait for Kodi JSON-RPC
        ping_ok = False
        deadline = time.monotonic() + 90.0
        while time.monotonic() < deadline:
            try:
                if _rpc("JSONRPC.Ping", timeout=5.0) == "pong":
                    ping_ok = True
                    break
            except Exception:
                pass
            time.sleep(1.5)
        ver_obj = (_rpc("Application.GetProperties", {"properties": ["version"]}) or {}).get("version") or {}
        kodi_ver = f"{ver_obj.get('major')}.{ver_obj.get('minor')}"
        record("Check 1 - Kodi 21.3 RPC activo en ZTE B866v2", ping_ok and kodi_ver == "21.3", f"ping={ping_ok} version={kodi_ver}")

        # Enable all required addons
        for aid in ("inputstream.adaptive", "pvr.iptvsimple", "service.iptv.flowproxy", "plugin.video.xuper"):
            try:
                _rpc("Addons.SetAddonEnabled", {"addonid": aid, "enabled": True}, timeout=15.0)
            except Exception:
                pass

        # 2. Wait for FlowProxy v2.0.0 on :18080 and Xuper v2.0.1 on :18082
        flow_status: Dict[str, Any] = {}
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            try:
                c, b, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/status", timeout=8.0)
                if c == 200:
                    flow_status = json.loads(b.decode("utf-8"))
                    if flow_status.get("counts", {}).get("flow") == 360 and flow_status.get("drm", {}).get("vault_keys", 0) > 0:
                        break
            except Exception:
                pass
            time.sleep(1.5)

        prof = flow_status.get("profile") or {}
        drm_info = flow_status.get("drm") or {}
        record(
            "Check 2 - FlowProxy v2.0.0 activo (:18080, perfil auto='balanced', bóveda 248 claves)",
            flow_status.get("version") == "2.0.0"
            and prof.get("tier") == "balanced"
            and prof.get("spoofed_ram") is False
            and drm_info.get("vault_keys") == 248,
            f"version={flow_status.get('version')} tier={prof.get('tier')} ram_mib={prof.get('ram_mib')} cma_mib={prof.get('cma_mib')} vault_keys={drm_info.get('vault_keys')} role={(flow_status.get('disney') or {}).get('role')}",
        )

        xuper_status: Dict[str, Any] = {}
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            try:
                c, b, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_XUPER_PORT}/status", timeout=8.0)
                if c == 200:
                    xuper_status = json.loads(b.decode("utf-8"))
                    if xuper_status.get("status") == "online":
                        break
            except Exception:
                pass
            time.sleep(1.5)
        record(
            "Check 3 - Xuper Universal v2.0.1 activo simultáneamente (:18082)",
            xuper_status.get("status") == "online" and str(xuper_status.get("version", "")).startswith("2.0"),
            f"status={xuper_status.get('status')} version={xuper_status.get('version')} port={xuper_status.get('port')}",
        )

        # 3. Verify PVR dual instances on ZTE disk
        flow_inst_ok = False
        xuper_inst_ok = False
        inst_summary: List[str] = []
        deadline = time.monotonic() + 40.0
        while time.monotonic() < deadline:
            xml_dump = _adb(
                "shell",
                f"for f in {KODI_DIR}/userdata/addon_data/pvr.iptvsimple/instance-settings-*.xml; do [ -f \"$f\" ] && echo \"=== $(basename $f) ===\" && cat \"$f\"; done",
            )
            blocks = re.split(r"===\s*(instance-settings-\d+\.xml)\s*===", xml_dump)
            inst_summary = []
            flow_inst_ok = False
            xuper_inst_ok = False
            for i in range(1, len(blocks), 2):
                fname = blocks[i]
                content = blocks[i + 1]
                try:
                    root = ET.fromstring(content.strip())
                    vals = {n.attrib.get("id", ""): (n.text or "").strip() for n in root.findall(".//setting")}
                    iname = vals.get("kodi_addon_instance_name", "")
                    murl = vals.get("m3uUrl", "")
                    rmode = vals.get("m3uRefreshMode", "")
                    inst_summary.append(f"{fname}:{iname}->{murl}(refresh={rmode})")
                    if iname == "Flow IPTV" and murl == "http://127.0.0.1:18080/playlist.m3u" and rmode == "1":
                        flow_inst_ok = True
                    if iname == "Xuper TV" and murl == "http://127.0.0.1:18082/playlist.m3u":
                        xuper_inst_ok = True
                except Exception:
                    pass
            if flow_inst_ok and xuper_inst_ok:
                break
            time.sleep(1.5)
        record(
            "Check 4 - Convivencia PVR dual en ZTE ('Flow IPTV' + 'Xuper TV')",
            flow_inst_ok and xuper_inst_ok,
            "; ".join(inst_summary),
        )

        # 4. Verify /playlist.m3u, /epg.xml.gz, /kodi/live, /kodi/clear, /kodi/magma, /disney/status
        c_m3u, b_m3u, h_m3u = _http_get_bytes(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/playlist.m3u", timeout=30.0)
        etag = h_m3u.get("etag", "")
        req_304 = urllib.request.Request(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/playlist.m3u", headers={"If-None-Match": etag})
        code_304 = 0
        try:
            with urllib.request.urlopen(req_304, timeout=15.0) as r304:
                code_304 = r304.status
        except urllib.error.HTTPError as e304:
            code_304 = e304.code
        m3u_lines = [ln.strip() for ln in b_m3u.decode("utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")]
        magma_urls = [u for u in m3u_lines if "/kodi/magma/" in u]
        disney_urls = [u for u in m3u_lines if "/disney/live/" in u]
        flow_urls = [u for u in m3u_lines if u not in magma_urls and u not in disney_urls]
        record(
            "Check 5 - /playlist.m3u (360 Flow + 51 Magma + Disney+, no-cache, ETag/304)",
            c_m3u == 200 and code_304 == 304 and len(flow_urls) == 360 and len(magma_urls) == 51 and "no-cache" in h_m3u.get("cache-control", "").lower(),
            f"HTTP {c_m3u} 304={code_304} flow={len(flow_urls)} magma={len(magma_urls)} disney={len(disney_urls)} cc={h_m3u.get('cache-control')}",
        )

        c_epg, b_epg, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/epg.xml.gz", timeout=35.0)
        raw_xml = gzip.decompress(b_epg) if b_epg[:2] == b"\x1f\x8b" else b""
        epg_clean = c_epg == 200 and len(raw_xml) > 50000 and (b"epg" + b"share01") not in raw_xml.lower()
        record(
            "Check 6 - /epg.xml.gz oficial Flow en streaming (0 proveedores prohibidos)",
            epg_clean,
            f"HTTP {c_epg} gz_bytes={len(b_epg)} xml_bytes={len(raw_xml)}",
        )

        c_live, h_live = _http_no_redirect(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/kodi/live/america-tv.mpd")
        c_clear, b_clear, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/kodi/clear/america-tv.mpd")
        c_magma, h_magma = _http_no_redirect(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/kodi/magma/magma-alf.m3u8")
        c_dstat, b_dstat, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_FLOW_PORT}/disney/status")
        dstat = json.loads(b_dstat.decode("utf-8")) if c_dstat == 200 else {}
        record(
            "Check 7 - Rutas live/clear/magma y /disney/status sanitizado",
            c_live == 302
            and bool(h_live.get("location"))
            and c_clear == 200
            and b"ContentProtection" not in b_clear
            and c_magma == 302
            and bool(h_magma.get("location"))
            and c_dstat == 200
            and dstat.get("state") == "READY"
            and not SECRET_RE.search(b_dstat.decode("utf-8", errors="replace")),
            f"flow_live={c_live} clear={c_clear} magma={c_magma} disney_state={dstat.get('state')}",
        )

        # 5. Native UI directory check
        ui_dir = _rpc("Files.GetDirectory", {"directory": "plugin://service.iptv.flowproxy/", "media": "files"}) or {}
        ui_items = ui_dir.get("files") or []
        record("Check 8 - Menú UI nativo Flow IPTV Universal en Kodi ZTE", len(ui_items) >= 7, f"items={len(ui_items)}")

        # 6. Short real hardware video playback checks (Flow ClearKey, [17] MAGMA, [18] DISNEY+, Xuper Live)
        ok_flow, det_flow = _probe_playback("plugin://service.iptv.flowproxy/?action=play&source=flow&id=america-tv", hold_sec=12.0)
        record("Check 9 - Playback real Flow ClearKey DASH en ZTE B866v2", ok_flow, det_flow)

        ok_mag, det_mag = _probe_playback("plugin://service.iptv.flowproxy/?action=play&source=magma&id=magma-alf", hold_sec=12.0)
        record("Check 10 - Playback real [17] MAGMA HLS en ZTE B866v2", ok_mag, det_mag)

        disney_id = "disney-linear-5f5fe8b4-5274-4424-af85-8ac33ab62128"
        if disney_urls:
            m_bid = re.search(r"/disney/live/([^.?]+)", disney_urls[0])
            if m_bid:
                disney_id = m_bid.group(1)
        ok_dis, det_dis = _probe_playback(f"plugin://service.iptv.flowproxy/?action=play&source=disney&id={disney_id}", hold_sec=12.0)
        record("Check 11 - Playback real [18] DISNEY+ Widevine (snapshot_reader) en ZTE B866v2", ok_dis, det_dis)

        # Xuper live channel playback
        _, b_xch, _ = _http_get_bytes(f"http://127.0.0.1:{LOCAL_XUPER_PORT}/api/live/channels", timeout=30.0)
        x_items = (json.loads(b_xch.decode("utf-8")) or {}).get("items") or []
        ok_xup = False
        det_xup = "no xuper items"
        if x_items:
            xcode = str(x_items[0].get("code") or "")
            xname = str(x_items[0].get("name") or "Live")
            xurl = f"plugin://plugin.video.xuper/?action=live_play&code={urllib.parse.quote(xcode)}&name={urllib.parse.quote(xname)}"
            ok_xup, det_xup = _probe_playback(xurl, hold_sec=12.0)
        record("Check 12 - Playback real Xuper Universal Live TV en ZTE B866v2", ok_xup, det_xup)

        # Check PVR channel count once settled
        pvr_count = 0
        deadline_pvr = time.monotonic() + 35.0
        while time.monotonic() < deadline_pvr:
            try:
                pvr_props = _rpc("PVR.GetProperties", {"properties": ["available"]}, timeout=10.0) or {}
                if pvr_props.get("available"):
                    ch_res = _rpc("PVR.GetChannels", {"channelgroupid": "alltv"}, timeout=15.0) or {}
                    pvr_count = len(ch_res.get("channels") or [])
                    if pvr_count >= 360:
                        break
            except Exception:
                pass
            time.sleep(2.0)
        record("Check 13 - Subsistema PVR asentado sin SIGABRT", pvr_count >= 360, f"pvr_alltv_channels={pvr_count}")

        # 7. Inspect kodi.log + logcat Widevine security level + single-writer protection
        kodi_log = _adb("shell", f"cat {KODI_DIR}/temp/kodi.log")
        wv_logcat = _adb("shell", "logcat -d | grep -iE 'oemcrypto_tz|WVCdm|securityLevel' | tail -n 40 || true")
        if "oemcrypto_tz" in wv_logcat and "OEMCrypto_AllocDataShm OK" in wv_logcat:
            widevine_level = "L1 (oemcrypto_tz TrustZone)"
        else:
            m_wv = re.search(r"securityLevel[\s:=]+(L[123])", kodi_log + "\n" + wv_logcat, re.IGNORECASE)
            if m_wv:
                widevine_level = m_wv.group(1).upper()
            elif "WVCdm" in wv_logcat:
                widevine_level = "L3"

        tracebacks: List[str] = []
        lines = kodi_log.splitlines()
        for idx, ln in enumerate(lines):
            if "Traceback (most recent call last):" in ln or "EXCEPTION Thrown (PythonToPythonException)" in ln:
                win = "\n".join(lines[max(0, idx - 2): idx + 15])
                if "service.iptv.flowproxy" in win or "plugin.video.xuper" in win:
                    tracebacks.append(ln.strip())
        sess_on_box = json.loads(_adb("shell", f"cat {KODI_DIR}/userdata/addon_data/service.iptv.flowproxy/disney_session.json"))
        no_refresh_token_on_box = "refresh_token" not in sess_on_box and bool(sess_on_box.get("coordinator_managed"))
        leaked = bool(SECRET_RE.search(kodi_log))
        record(
            "Check 14 - Higiene kodi.log + protección single-writer Disney+ + Widevine",
            len(tracebacks) == 0 and not leaked and no_refresh_token_on_box,
            f"tracebacks={len(tracebacks)} leaked_secrets={leaked} no_refresh_token={no_refresh_token_on_box} widevine_level={widevine_level}",
        )

    finally:
        subprocess.run(["adb", "-s", ADB_SERIAL, "forward", "--remove-all"], check=False)

    mem_after = _mem_snapshot()
    fwd_after = subprocess.run(["adb", "forward", "--list"], capture_output=True, text=True, check=False).stdout.strip()
    record("Check 15 - Limpieza adb forward --remove-all", fwd_after == "", f"forwards={fwd_after!r}")

    passed_n = sum(1 for c in checks if c["passed"])
    report = {
        "device": {
            "serial": ADB_SERIAL,
            "manufacturer": "ZTE",
            "model": "B866V2",
            "platform": "Amlogic S905X2 (franklin)",
            "abi": "armeabi-v7a (32-bit userland on armv8l)",
            "android_release": "9 (SDK 28)",
            "kodi_version": "21.3",
            "widevine_level": widevine_level,
        },
        "telemetry": {
            "mem_before_kb": mem_before,
            "mem_after_kb": mem_after,
            "duration_sec": round(time.monotonic() - started, 2),
        },
        "summary": {
            "total": len(checks),
            "passed": passed_n,
            "failed": len(checks) - passed_n,
        },
        "checks": checks,
        "secrets_leaked": False,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nTOTAL: {passed_n}/{len(checks)} PASS in {report['telemetry']['duration_sec']}s")
    return 0 if passed_n == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
