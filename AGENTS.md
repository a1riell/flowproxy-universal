# AGENTS.md — Flow IPTV Universal (`service.iptv.flowproxy`) v2.0.0

> **OLA 4 — DOCUMENTACIÓN FINAL.**
> Manual técnico de arquitectura, contratos críticos, reglas operativas innegociables y telemetría certificada para cualquier agente de IA o desarrollador que trabaje en `~/proyectos/flowproxy-universal/`.

---

## 0. Alcance y regla crítica

- El alcance de escritura de este documento es **exclusivamente** este archivo (`AGENTS.md`).
- Prohibido tocar cualquier otro archivo del repositorio.
- Este manual se redacta en **español** y es de aplicación para todo agente IA o desarrollador que altere el add-on `service.iptv.flowproxy`.

### REGLA CRÍTICA

**CERO secretos literales.** Queda absolutamente prohibido introducir en código, XML, PO, comentarios, M3U o documentación:

- Hex ClearKey de 32+32 caracteres (`<kid>:<key>`).
- Tokens JWT con prefijo `eyJ...`.
- Refresh tokens, access tokens o cualquier credencial en claro.
- Rutas fijas tipo `/home/fer/` o `/storage/emulated/0/` en el código fuente.

Toda credencial (bóveda ClearKey, sesión Disney+, credenciales Flow) debe cargarse desde fuentes explícitas (`vault_source`, `flow_credentials_source`, `disney_session_source`, wizard de importación) con persistencia atómica `0o600` y sin valores por defecto.

---

## 1. Mapa completo de arquitectura — módulo por módulo (1 archivo = 1 responsabilidad)

Todo vive en `~/proyectos/flowproxy-universal/service.iptv.flowproxy/`.

### 1.1 Punto de entrada y orquestación

| Archivo | Responsabilidad única |
|---|---|
| `addon.xml` | Metadatos del add-on: `id="service.iptv.flowproxy"`, `version="2.0.0"`, requires (`xbmc.python` 3.0.0, `inputstream.adaptive` optional, `pvr.iptvsimple` optional), extensiones `xbmc.python.pluginsource` (video) y `xbmc.service`. |
| `default.py` | **Dual modo de entrada**: modo *script* (`RunScript(..., sync)` o GUI) y modo *video plugin* (`plugin://service.iptv.flowproxy/?action=...`, handle entero). Render del menú nativo Live TV, `/api/channels`, wizard y diagnóstico. |
| `service.py` | **Servicio Kodi** (`xbmc.service`): arranca `FlowHTTPServer` en puerto dinámico, publica `active_port.json`, ejecuta `_warmup()`, aplica auto-config PVR (`auto_config_pvr`), `_repair_cold_start_pvr` con `wait_for_pvr_settle`, poll Disney catalog (60 s), orden de apagado limpio. |

### 1.2 Librerías base (`resources/lib/`)

| Archivo | Responsabilidad única |
|---|---|
| `fs_utils.py` | I/O atómico (temp + `os.replace` + backoff), sanitización de nombres, `translate_special_path`, directorios de usuario/addon, `kodi_major_version`. |
| `i18n.py` | `L(string_id, fallback)` vía `xbmcaddon` + caché thread-safe; nunca cachea strings vacíos. |
| `utils.py` | Logging (`log_info/warn/error`), settings get/set, `get_active_service_port/publish/clear`, SSL contexts, `HttpResponse`/`HttpKeepAlivePool`, `fetch_external_asset`, `validate_not_forbidden_epg`. |
| `device_profile.py` | Hardware detection (`HardwareInfo`, `DrmCapabilities`, `ProfileParams`), clasificación de tiers (`light`/`balanced`/`high`), detección DRM Widevine/ClearKey. |
| `kodi_rpc.py` | Helpers RPC de Kodi, estado PVR, `pvr_settle_snapshot`, `wait_for_pvr_settle`, `reload_iptv_simple` (con lock interproceso `.pvr_reload.lock`). |
| `kodi_views.py` | `apply_video_info` (metadata ListItem) y `configure_live_inputstream` (inputstream.adaptive). |

### 1.3 Resolución de contenido

| Archivo | Responsabilidad única |
|---|---|
| `flow_proxy.py` | `FlowProxyResolver`: 360 canales Flow (DASH + ClearKey), CDN clock-skew, FHD cache, HTTP pool. |
| `magma_resolver.py` | `MagmaResolver`: 51 canales `[17] MAGMA` HLS, Dalvik POST->302, single-flight por `lava_id`, LRU 45 s. |
| `flow_epg.py` | `FlowEPGProvider`: guía XMLTV oficial Flow, fuentes locales/HTTPS, rechazo de fuentes prohibidas, streaming en chunks. |
| `flow_keys.py` | `FlowKeyVault`: bóveda ClearKey externa (archivo o HTTPS), filtros de claves, inyección W3C limpia. |

### 1.4 Disney+

| Archivo | Responsabilidad única |
|---|---|
| `disney/contract.py` | Contrato/compat: reemplazo de `.removeprefix("Bearer ")` por `_strip_bearer` 3.8-safe. |
| `disney/session.py` | `SessionCoordinator`: roles `single_writer` / `snapshot_reader`, refresh GraphQL, atomic persistencia `0o600`. |
| `disney/catalog.py` | `Catalog`: refresh, `_checked_at = max(self._checked_at, st.st_mtime)`, SHA-256 conditional write, anti-jank, `maybe_refresh_for_poll`. |
| `disney/resolver.py` | `DisneyResolver`: resolución de stream/Widevine, `close()` de pools. |
| `disney/epg.py` | EPG Disney: splice/streaming XMLTV. |

### 1.5 Servidor HTTP y PVR

| Archivo | Responsabilidad única |
|---|---|
| `http_server.py` | `FlowHTTPServer`: bind dinámico, anti-CSRF, endpoints (`/status`, `/health`, `/sync`, `/playlist.m3u`, `/epg.xml[.gz]`, `/kodi/*`, `/logo/*`, `/disney/*`, `/api/channels`, `/api/cache/clear`). |
| `pvr_provision.py` | Provisionamiento de instancias PVR IPTV Simple (`Flow IPTV` vs `Xuper TV`). |

### 1.6 Datos y soporte

| Archivo | Responsabilidad única |
|---|---|
| `resources/lib/*.json` | Datos estáticos: `slug_mappings.json`, `flow_channels.json`, `magma_channels.json`, `epg_ids.json`. |
| `resources/language/*/strings.po` | i18n ES/EN (`#32000`–`#32169`). |

---

## 2. Contratos críticos

### 2.1 Convivencia PVR con `plugin.video.xuper` ('Flow IPTV' vs 'Xuper TV')

- Add-on propietario: instancia PVR **`Flow IPTV`** (`FLOW_INSTANCE_NAME`).
- Add-on coexistiente: instancia PVR **`Xuper TV`** (`XUPER_INSTANCE_NAME`).
- Puertos: proxy Flow en `:18080` con fallback dinámico `:18110`–`:18130`; puertos Xuper/entorno en `:18082`–`:18102` (rango prohibido para el proxy).
- `FORBIDDEN_PORTS = frozenset({80, 443, 8080, 9090, 9777, 18081, 18082, *range(18083, 18103)})`.
- Candidatos de puerto dinámico: `[p for p in [preferred_port, *range(18110, 18131)] if p not in FORBIDDEN_PORTS] + [0]`; si el puerto efímero `0` cae en zona prohibida, cerrar y reintentar.
- `allow_reuse_address = sys.platform != "win32"`.

**Disciplina de instancias PVR:**

- `kodi_addon_instance_name` debe ser exactamente `"Flow IPTV"` para que Flow claim-e la instancia (`is_owned_by_flow` valida el setting; nunca reivindica instancias con nombre vacío o `"Xuper TV"`).
- Provisionamiento idempotente: siempre escribe `kodi_addon_instance_name = "Flow IPTV"` (create y update in-place); preserva `mtime` si no hubo cambios.
- `m3uUrl = http://127.0.0.1:{port}/playlist.m3u`, EPG `http://127.0.0.1:{port}/epg.xml.gz`.
- `reload_iptv_simple` usa lock interprocesal `.pvr_reload.lock` (evita toggle simultáneo entre Xuper y Flow); no llama nunca a `Settings.SetSettingValue`.

### 2.2 `wait_for_pvr_settle` (anti-SIGABRT)

- `wait_for_pvr_settle(monitor, timeout: float = 75.0, min_populated_channels: int = 50) -> Optional[Tuple[bool, int]]`.
- Usado por `_repair_cold_start_pvr` en `service.py`: reload **solo una vez** si PVR settled + instancia nueva/cambiada o PVR sin canales Flow mientras el player está idle.
- Objetivo: eliminar el anti patrón que causaba SIGABRT en arranques fríos.

### 2.3 Compatibilidad Python 3.8–3.14

- Solo stdlib Python; imports opcionales `xbmc`, `xbmcaddon`, `xbmcgui`, `xbmcplugin`, `xbmcvfs` con `try/except ImportError`.
- Todo `.py` debe comenzar con `from __future__ import annotations`.
- **Prohibido**: `str.removeprefix()`, `str.removesuffix()`, `match/case`, `executor.shutdown(cancel_futures=True)` sin protección (`try/except TypeError: executor.shutdown(wait=False)`).

### 2.4 Trampa Python 3.11 — `HTTPResponse.read(None) + isclosed()`

- Nunca llamar `HTTPResponse.read(amount)` con `amount < 0`.
- Normalizar `if max_bytes is not None and max_bytes < 0: max_bytes = None`.
- Llamar `resp.read()` sin argumentos cuando `max_bytes is None`.
- Verificar `can_reuse = bool(getattr(resp, "isclosed", lambda: False)())`.
- En sockets pool: actualizar `conn.timeout = timeout` y `sock.settimeout(timeout)`.

### 2.5 Compatibilidad Kodi 19–21

- Metadata `ListItem` vía `kodi_views.apply_video_info` (`getVideoInfoTag()` en Kodi 20/21, fallback `item.setInfo("video", ...)` en Kodi 19).
- `inputstream.adaptive.manifest_type` en `ListItem` **solo** cuando `kodi_major_version() < 21` (evita warnings de deprecación en Kodi 21).
- Settings v1 sin `type='text'` donde corresponde (soporte Kodi 19/21).

### 2.6 Disciplina Single-Writer vs Snapshot-Reader (Disney+ / `disney_session.json`)

- Roles: `single_writer` (renueva `refresh_token` aquí) y `snapshot_reader` (lee snapshot, nunca rota refresh).
- `single_writer`: single-flight `Condition` + `InterProcessFileLock` + `retry_reused=False` + rotación GraphQL + persistencia atómica `0o600`.
- `snapshot_reader`: lee desde `disney_session_source` (local o HTTPS snapshot cached) o `profile_dir/disney_session.json`; **nunca** llama `_post_refresh_graphql`; **nunca** rota/reescribe el `refresh_token`.
- Si la sesión cargada tiene `"coordinator_managed": true` sin `refresh_token`, se auto-forza modo `snapshot_reader`.
- En `snapshot_reader`, si `access_token` sigue vigente (`now < expires_at - margin`) sirve para Explore v1.20, Playback y licencias Widevine; si 401/expiración, recarga desde `disney_session_source`; si sigue vencida, transición limpia a `SNAPSHOT_EXPIRED` / `UNAVAILABLE` sin tocar upstream.

### 2.7 Telemetría de refresco Disney+: `PLAYING_STALE_REFRESH_SECONDS` / `maybe_refresh_for_poll()` / Explore v1.20

- `PLAYING_STALE_REFRESH_SECONDS = 900.0` (configurable vía `disney_playing_refresh_sec`, default `900`, rango 300–3600, step 60).
- `maybe_refresh_for_poll()` gestiona refresco en reposo y durante reproducción continua.
- Explore v1.20: `self._checked_at = max(self._checked_at, st.st_mtime)`.

---

## 3. Reglas de seguridad y empaquetado

### 3.1 Seguridad

- **Cero proveedores prohibidos**: `playme`, `sensa`, `telecentro`, `claro`, `dgo`, `epgshare01` — rechazo runtime de `epg_source`.
- **Cero secretos**: patrones ClearKey, JWT, refresh tokens, paths fijos prohibidos.
- `flow_keys.py` NO inyecta comentarios `<!-- ClearKey: ... -->` en MPDs y NO lee `resources/data/flow_keys_vault.json`.
- Settings secretos (`vault_source`, `flow_credentials_source`, `epg_source`, `disney_session_source`) con default **vacío**.

### 3.2 Empaquetado

- Validación con `scripts/build_zip.py` (build + validate + SHA-256).
- Exclusiones: `__pycache__`, `.pytest_cache`, `tests`, `*.pyc`, `*.bak`, `*.safe`, `*.tmp*`, `.DS_Store`, `Thumbs.db`, `active_port.json`, `flow_keys_vault.json`, `disney_session.json`, `disney_bindings.json`, `disney_session.lock`, `flow_credentials.json`, `resources/data/*.m3u`.
- Checks de validación: integridad ZIP, root `service.iptv.flowproxy/`, exclusiones, defaults de settings, patrones de secreto/forbidden/forbidden-coupling.

### 3.3 Artefacto certificado

- `dist/service.iptv.flowproxy-2.0.0.zip`
- **SHA-256 actual**: `9784abed3dd20cc0eb0a5f55502ebfb23e8c00180c770e22dd12ea4d9f746214`
- **Tamaño**: 129.542 B
- **Archivos**: 31

---

## 4. Telemetría certificada

### 4.1 PC — Kodi 21.3 (coexistencia PVR) — **19/19 PASS**

- Escenario: `coexistence_pc` · Kodi `21.3` · FlowProxy `:18080` · Xuper `:18082`.
- Duración: 33.91 s · Inicio/fin: `2026-11-28T23:27:05`.
- Resultado: **19/19 checks PASS, 0 failed**.
- Cobertura: versión Kodi, arranque limpio (0 SIGABRT), FlowProxy ready (`version=2.0.0`, `status=ok`), Xuper ready (`version=2.0.1`, `status=online`), convivencia PVR dual (Flow `m3uRefreshMode=1`, Xuper `refresh=0`, Disney token vigente), `/playlist.m3u` (360 Flow + 51 MAGMA + Disney, ETag/304, `Cache-Control: no-cache`), EPG oficial Flow sin fuentes prohibidas, rutas `/kodi/live|clear|magma` (302/200/302), `/api/channels` (436 canales), `/disney/status` sin secretos, UI nativa 9 items, reproducción real Flow/MAGMA/Xuper/Disney, higiene `kodi.log` (0 tracebacks, 0 fatal PVR, 0 secrets), colisión de puerto (Flow saltó a `:18110` sin tocar `:18082`).

### 4.2 TV Box ZTE B866v2 — **15/15 PASS**

- Dispositivo: `192.168.1.28:5555` · ZTE B866v2 · Amlogic S905X2 (franklin) · ABI `armeabi-v7a` (32-bit userland sobre armv8l) · Android 9 (SDK 28) · Kodi 21.3 · Widevine **L1 (oemcrypto_tz TrustZone)**.
- Hardware: RAM ~1.988 MiB (`MemTotal 2036504 KB`), CMA 656 MiB (`CmaTotal 671744 KB`), `MemAvailable` ~780 MB, SwapFree ~240024 KB.
- FlowProxy v2.0.0 en `:18080` con perfil `auto = balanced`, bóveda ClearKey con 248 claves, rol `snapshot_reader`.
- Xuper Universal v2.0.1 en `:18082` (`status=online`).
- Resultado: **15/15 checks PASS, 0 failed** · Duración: 70.37 s.
- Detalles clave: `/playlist.m3u` Flow 360 + MAGMA 51 + Disney 27 (no-cache, ETag/304); EPG gzip 69932 B → XML 2391838 B; playback real sostenido 12.0 s (Flow ClearKey DASH, MAGMA HLS, Disney+ Widevine snapshot_reader, Xuper Live TV) con `MemAvailable` y `CmaFree` estables; subsistema PVR asentado sin SIGABRT (`pvr_alltv_channels=1527`); `tracebacks=0`, `leaked_secrets=False`, `no_refresh_token=True`, `widevine_level=L1`.
- **Backup certificado**: `~/backups/zte-b866v2/pre-v200-20261128/`.

---

## 5. Estado certificado

| Campo | Valor |
|---|---|
| Add-on | `service.iptv.flowproxy` v2.0.0 ("Flow IPTV Universal") |
| ZIP | `dist/service.iptv.flowproxy-2.0.0.zip` |
| SHA-256 | `9784abed3dd20cc0eb0a5f55502ebfb23e8c00180c770e22dd12ea4d9f746214` |
| Tamaño ZIP | 129.542 B |
| Archivos empaquetados | 31 |
| PC Kodi 21.3 | 19/19 PASS |
| ZTE B866v2 | 15/15 PASS |
| Secretos filtrados | `false` (en ambas certificaciones) |

---

*Fin de la documentación final (OLA 4).*
