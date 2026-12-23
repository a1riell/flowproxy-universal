# AGENTS.md — Flow IPTV Universal (`service.iptv.flowproxy`) v2.1.12

> **DOCUMENTACIÓN TÉCNICA VIGENTE v2.1.12.**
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
| `addon.xml` | Metadatos del add-on: `id="service.iptv.flowproxy"`, `version="2.1.12"`, requires (`xbmc.python` 3.0.0, `inputstream.adaptive` optional, `pvr.iptvsimple` optional), extensiones `xbmc.python.pluginsource` (video) y `xbmc.service`. |
| `default.py` | **Dual modo de entrada**: modo *script* (`RunScript(..., sync)` o GUI) y modo *video plugin* (`plugin://service.iptv.flowproxy/?action=...`, handle entero). Render del menú nativo Live TV (incl. DGO y listas M3U externas), `/api/channels`, wizard y diagnóstico. |
| `service.py` | **Servicio Kodi** (`xbmc.service`): **bind temprano** de `FlowHTTPServer` en puerto dinámico antes del warmup, `active_port.json`, `_warmup()` en segundo plano, `auto_config_pvr`, `_repair_cold_start_pvr` (`wait_for_pvr_settle`), poll Disney catalog, pull periódico `snapshot_reader` Disney/DGO, detección de despertar/Doze (`wall - mono > 60 s`) cerrando pools e invalidando cachés, recarga PVR `0 -> N` para `custom_m3u`, reintentos de primer EPG (`30/60/120 s`), `_StopAwareMonitor`, `PvrFullscreenGuard` y apagado acotado a <100 ms. |

### 1.2 Librerías base (`resources/lib/`)

| Archivo | Responsabilidad única |
|---|---|
| `fs_utils.py` | I/O atómico (temp + `os.replace` + `is_writable_dir()` FUSE-safe), sanitización de nombres, `translate_special_path`, directorios de usuario/addon, `kodi_major_version`. |
| `i18n.py` | `L(string_id, fallback)` vía `xbmcaddon` + caché thread-safe; nunca cachea strings vacíos. |
| `utils.py` | Logging (`log_info/warn/error`), settings get/set, `get_active_service_port/publish/clear`, `create_verified_ssl_context()` con carga de CA APEX Android 14+ (`/apex/com.android.conscrypt/cacerts`), `HttpResponse`/`HttpKeepAlivePool` (strip de `Authorization`/`Cookie`/`Proxy-Authorization` en redirects cross-host), `fetch_external_asset`, `validate_not_forbidden_epg`, `Path.home()` protegido. |
| `device_profile.py` | Hardware detection (`HardwareInfo`, `DrmCapabilities`, `ProfileParams`), clasificación de tiers (`light`/`balanced`/`high`), subperfil `light_linux` (`<= 1536 MiB`), TV Box 4K Android/ARM (`2048–4096 MiB` se mantiene `balanced` sin degradar a `light`) y detección DRM Widevine/ClearKey. |
| `kodi_rpc.py` | Helpers RPC de Kodi, estado PVR, `pvr_settle_snapshot`, `wait_for_pvr_settle`, `reload_iptv_simple` (con lock interproceso `.pvr_reload.lock`). |
| `kodi_views.py` | `apply_video_info` (metadata ListItem) y `configure_live_inputstream` (inputstream.adaptive). |
| `pvr_fullscreen_guard.py` | Guarda de transición a pantalla completa PVR (evita flashes/overlays tras `Player.OnPlay`). |

### 1.3 Resolución de contenido y sincronización remota

| Archivo | Responsabilidad única |
|---|---|
| `flow_proxy.py` | `FlowProxyResolver`: 360 canales Flow (DASH + ClearKey), CDN clock-skew, FHD cache (`_wl` fix), HTTP pool. |
| `flow_cdntoken.py` | Sesión M11 Flow + firma `cdntoken` v2, caché atómica `flow_session_cache.json` (`0o600`), compatible con credenciales `cloud_client` WEB y `stationary` SmartTV emitidas por coordinadores externos/headless. |
| `magma_resolver.py` | `MagmaResolver`: 53 canales activos `[17] MAGMA` HLS (`63` en catálogo, `10` caídos deshabilitados), Dalvik POST->302, single-flight por `lava_id`, LRU 45 s. |
| `flow_epg.py` | `FlowEPGProvider`: guía XMLTV oficial Flow, fuentes locales/HTTPS, rechazo de fuentes prohibidas, saneamiento `<icon>` remoto (`local_logos_only=True`), streaming en chunks, gzip nivel 4, `no-store` en EPG sintético de primer arranque + `_notify_first_epg_ready`, fallback SSL restringido estrictamente a `ssl.SSLCertVerificationError`. |
| `flow_keys.py` | `FlowKeyVault`: bóveda ClearKey externa (archivo o HTTPS/Gist `.dat` XOR-SHA256 con ETag 304), persistencia atómica `0o600` de la bóveda embebida de cold-start a `profile_dir/flow_keys_vault.json` cuando no existe aún, lookup O(1) por `key_id` para `direct_url` (`v2.1.6`), índice `channel_id` CDN, inyección W3C limpia. |
| `dgo_resolver.py` | `DgoResolver`: `[20] DGO BACKUP` opt-in (`107` canales = `89` DASH ClearKey-first + `18` FAST HLS), coalescencia de `Period`s MediaTailor SCTE-35 (`v2.1.7`), ancla `Period` sin `@start` (`PT0.000S`) acotada a `24 h` (`v2.1.8`), `POST /dgo/license/{slug}` Widevine fallback. |
| `snapshot_sync.py` | Descarga/descifrado de snapshots `.dat` remotos (credenciales Flow, sesión Disney+ `snapshot_reader`, sesión DGO y bóveda ClearKey DGO). |
| `custom_m3u.py` | `CustomM3uManager`: soporte opt-in de hasta 2 listas M3U externas, descarga en background single-flight, guardas SSRF (inicial + cada redirect), límite gzip streaming `2 MiB`, escrituras atómicas FUSE-safe, offsets `tvg-chno` (`9000`/`10000`) y recarga PVR debounced en `0 -> N`. |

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
| `http_server.py` | `FlowHTTPServer`: bind dinámico, anti-CSRF, `stop_event`, hilos daemon con `BoundedSemaphore(max_workers)`, fast-path de snapshots de prewarm, `_m3u_cache_max_entries() == 2` en `light`, caché RAM gzip `/epg.xml.gz`, `no-store` en EPG sintético y endpoints (`/status`, `/health`, `/sync`, `/playlist.m3u`, `/epg.xml[.gz]`, `/kodi/*`, `/logo/*`, `/disney/*`, `/dgo/*`, `/api/channels`, `/api/cache/clear`). |
| `pvr_provision.py` | Provisionamiento de instancias PVR IPTV Simple (`Flow IPTV` vs `Xuper TV`). |
| `prewarm_store.py` | Snapshots atómicos `0o600` de playlist/EPG (`playlist.m3u`, `epg.xml.gz`, `prewarm_meta.json`) con ETag, edad máxima, validación de puerto, `_META_LOCK` para payload+metadatos y aceptación de URLs locales o `direct_url` públicos limpios (sin credenciales); rechazo de secretos. |

### 1.6 Datos y soporte

| Archivo | Responsabilidad única |
|---|---|
| `resources/lib/*.json` | Datos estáticos: `slug_mappings.json`, `flow_channels.json`, `magma_channels.json`, `dgo_channels.json`, `epg_ids.json`. |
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
- Si la instancia ya apunta al puerto activo (`provision_changed=False`) y existe un snapshot de prewarm válido, **no se recarga**: se evita la doble carga de EPG y el microcorte asociado.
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
- **Default seguro desde v2.1.11:** las instalaciones limpias arrancan como `snapshot_reader` (`settings.xml`, fallbacks de runtime, constructor de `DisneySessionManager`, `import_session_from_source()` y asistente guiado con lector primero). `single_writer` requiere elección explícita; actualizar un perfil existente no reescribe el rol guardado.
- `single_writer`: single-flight `Condition` + `InterProcessFileLock` + `retry_reused=False` + rotación GraphQL + persistencia atómica `0o600`.
- `snapshot_reader`: lee desde `disney_session_source` (local o HTTPS snapshot cached) o `profile_dir/disney_session.json`; **nunca** llama `_post_refresh_graphql`; **nunca** rota/reescribe el `refresh_token`.
- Si la sesión cargada tiene `"coordinator_managed": true` sin `refresh_token`, se auto-forza modo `snapshot_reader`.
- En `snapshot_reader`, si `access_token` sigue vigente (`now < expires_at - margin`) sirve para Explore v1.20, Playback y licencias Widevine; si 401/expiración, recarga desde `disney_session_source`; si sigue vencida, transición limpia a `SNAPSHOT_EXPIRED` / `UNAVAILABLE` sin tocar upstream.

### 2.7 Telemetría de refresco Disney+: `PLAYING_STALE_REFRESH_SECONDS` / `maybe_refresh_for_poll()` / Explore v1.20

- `PLAYING_STALE_REFRESH_SECONDS = 900.0` (configurable vía `disney_playing_refresh_sec`, default `900`, rango 300–3600, step 60).
- `maybe_refresh_for_poll()` gestiona refresco en reposo y durante reproducción continua.
- Explore v1.20: `self._checked_at = max(self._checked_at, st.st_mtime)`.

### 2.8 Arranque rápido, `prewarm_store` y cierre <100 ms

- **Bind temprano**: `main()` inicia `flowproxy-http` y espera `server_ready` (timeout 5 s) **antes** de lanzar `_warmup()`. El objetivo operativo es exponer el puerto en **<0.5 s** incluso con bóveda, catálogo y EPG pesados.
- **Snapshot first**: durante el warmup, `/playlist.m3u`, `/epg.xml` y `/epg.xml.gz` se sirven desde `prewarm_store` si existe un snapshot válido para el puerto activo, con `ETag`/`304`.
- **Persistencia atómica `0o600`**: `_write_atomic()` usa `tempfile.mkstemp` en el mismo directorio, `fsync`, `chmod 0o600` y `os.replace`. Metadatos en `prewarm_meta.json` con `saved_at`, `etag_m3u`, `etag_epg`, `port`, `channel_count` y `program_count`. `_META_LOCK` serializa la escritura del payload y de los metadatos para que ambos queden consistentes.
- **Validaciones**: playlist con URLs locales (`127.0.0.1`, `localhost`, `plugin://`, `special://`) o `direct_url` públicos limpios (`http://`/`https://` sin usuario ni contraseña); se rechazan JWT, ClearKey, tokens, `Authorization` y credenciales embebidas. `_SECRET_RE` no confunde la cadena «Pass» con un secreto. EPG siempre se persiste gzip; edad máxima 24 h para playlist y 48 h para EPG; puerto distinto invalida el snapshot.
- **Caché RAM gzip**: `/epg.xml.gz` reutiliza el payload comprimido memorizado por ruta, `mtime` y tamaño, evitando recomprimir varios MB en cada petición.
- **Sin doble reload PVR**: si `provision_changed=False` y `_valid_snapshot_on_disk(_bound_port)` es verdadero, `_repair_cold_start_pvr` retorna sin recargar `pvr.iptvsimple`; se evita la doble carga de EPG.
- **Cierre acotado**: `shutdown_server()` activa `_stop_event`, detiene el HTTP en un hilo auxiliar y hace `join(timeout=0.1)`; `FlowEPGProvider` y los handlers respetan `stop_event`. Presupuesto de cierre **<100 ms**.

### 2.9 Subperfil `light_linux` (Linux embebido vs Android 1 GiB)

- `detect_embedded_linux()` reconoce CoreELEC/LibreELEC por `/etc/os-release` o `/storage/.kodi` sin rutas fijas de usuario.
- `_is_light_linux()` exige `platform="linux"`, RAM no falsificada, `ram_mib <= 1536` y (`ram_avail_mib >= 400` o Linux embebido).
- Solo se aplica en modo **Auto** (`mode not in _PROFILES`); si el usuario fuerza `Light`, se mantiene el perfil restrictivo.
- Parámetros `light_linux`: `local_logos_only=False`, Disney+ **720p**, bitrate **8,5 Mbps**, **8** workers HTTP, **3** logos simultáneos, **1 MB** por logo, **2** llamadas Disney+ concurrentes, caché FHD/M3U **256/10**, pool Flow **12 hosts / 4 por host**.
- Android 1 GiB conserva `light`: 720p, 4,5 Mbps, 6 workers, 2 logos, 512 KB, caché 256/6 y logos solo locales.

### 2.10 DGO Backup (`[20] DGO BACKUP`, MediaTailor SCTE-35 & Period anchor)

- Opt-in (`enable_dgo_backup`, default `false`): `107` canales (`89` DASH ClearKey-first + `18` FAST HLS) sin overhead ni imports cuando está deshabilitado.
- Coalescencia de `Period`s MediaTailor SCTE-35 contiguos (`v2.1.7`) para evitar freezes en cortes publicitarios y ancla de `Period` sin `@start` (`PT0.000S`) acotada a `24 h` (`v2.1.8`).
- Licencias Widevine fallback en `POST /dgo/license/{slug}`.

### 2.11 Listas M3U externas opt-in (`custom_m3u.py`)

- 2 slots configurables (`enable_custom_m3u_1/2`, `custom_m3u_1/2_url`, `custom_m3u_1/2_group`) que aceptan solo `#EXTINF` + `http(s)://` (ignoran `#KODIPROP`/`#EXTVLCOPT` y rutas locales).
- Descarga en background single-flight, validación SSRF inicial y por redirect, límite gzip streaming `2 MiB`, caché en memoria por `(mtime_ns, size, local_logos_only, group)`, `tvg-chno` offset `9000`/`10000` y recarga PVR debounced (`0 -> N`).

### 2.12 Android TV 14+ / Scoped Storage / Wake-Doze

- `create_verified_ssl_context()` carga CA APEX Conscrypt (`/apex/com.android.conscrypt/cacerts`) en Android 14+ cuando el almacén OpenSSL del embed Python queda vacío.
- `get_addon_profile_dir()` verifica escritura real con `is_writable_dir()`; `custom_m3u` y `prewarm_store` toleran fallos de `chmod` sobre FUSE.
- TV Boxes Android/ARM `2048–4096 MiB` permanecen en `balanced` aunque tengan `CmaTotal < 256 MiB` o `avail < 768 MiB` puntual (`light` estricto para `<= 1536 MiB`).
- Detección de salto `wall - mono > 60 s` en `service.py` al salir de Doze/standby para cerrar pools idle e invalidar cachés.

---

## 3. Reglas de seguridad y empaquetado

### 3.1 Seguridad

- **Cero proveedores prohibidos**: escaneo estático (`test_no_forbidden_providers_or_secrets.py`) sobre todo el árbol con excepción acotada (`DGO_ALLOWED_RELATIVE_PATHS`) únicamente para el backup opt-in DGO; rechazo en runtime de `validate_not_forbidden_epg` en `epg_source`.
- **Hardening HTTP/SSRF/DoS**: `custom_m3u.py` bloquea loopback/privadas/link-local/multicast en URL inicial y redirects y acota gzip streaming a `2 MiB`; `HttpKeepAlivePool` elimina `Authorization`/`Cookie`/`Proxy-Authorization` en redirects cross-host.
- **Cero secretos**: patrones ClearKey, JWT, refresh tokens, paths fijos prohibidos.
- **Snapshots de prewarm**: `prewarm_store` escribe con `0o600`, acepta URLs locales y `direct_url` públicos limpios sin credenciales, y rechaza JWT/ClearKey/`refresh_token`/`access_token`/`Authorization`; nunca persiste secretos en la playlist.
- **`snapshot_reader` Disney+ intacto**: no rota `refresh_token`, no llama a `_post_refresh_graphql` y falla cerrado sin red.
- `flow_keys.py` NO inyecta comentarios `<!-- ClearKey: ... -->` en MPDs y NO lee `resources/data/flow_keys_vault.json`.
- Settings secretos (`vault_source`, `flow_credentials_source`, `epg_source`, `disney_session_source`) con default **vacío**.

### 3.2 Empaquetado

- Validación con `scripts/build_zip.py` (build + validate + SHA-256).
- Exclusiones: `__pycache__`, `.pytest_cache`, `tests`, `*.pyc`, `*.bak`, `*.safe`, `*.tmp*`, `.DS_Store`, `Thumbs.db`, `active_port.json`, `initial_settings.json`, `flow_keys_vault.json`, `disney_session.json`, `disney_bindings.json`, `disney_session.lock`, `flow_credentials.json`, `resources/data/*.m3u`.
- Checks de validación: integridad ZIP, root `service.iptv.flowproxy/`, exclusiones, defaults de settings, patrones de secreto/forbidden/forbidden-coupling.

### 3.3 Artefacto certificado

- `dist/service.iptv.flowproxy-2.1.12.zip`
- **SHA-256 actual**: `7bcc09b6e41ecea3a2c8a65149eea52037cfdced7f3be19b53a457d2bcf25c27`
- **Tamaño**: 223,809 B
- **Archivos**: 39
- **Repositorio auto-update**: `dist/repository.iptv.flowproxy-2.1.0.zip` · SHA-256 `23d1929e0d96e98fc691466aa77f23cbfdfb87af04a943ae318a9e0b496cfc9b`
- **Suite**: 584 passed (`26` archivos de test)

### 3.3.1 Checklist OBLIGATORIO de Release & Auto-Update Repo (`repo/`)

> [!IMPORTANT]
> **Flujo innegociable en cada release.** Si alguien olvida regenerar `repo/`, el job `package` de GitHub Actions falla cerrado en `python scripts/build_repo.py --verify`.

1. `PYTHONPATH=service.iptv.flowproxy python3 -m pytest -q service.iptv.flowproxy/tests/` (todos los tests deben pasar).
2. `python3 scripts/build_zip.py` (genera y valida `dist/service.iptv.flowproxy-<ver>.zip`; excluye `initial_settings.json` y secretos).
3. `python3 scripts/build_repo.py` (regenera `repo/`, `dist/repository.iptv.flowproxy-2.1.0.zip`, `addons.xml`, `addons.xml.sha256`, `addons.xml.md5`, sidecars `.sha256` por ZIP e `index.html`).
4. `python3 scripts/build_repo.py --verify` (verificación *fail-closed* de versiones y hashes SHA-256/MD5 entre `addon.xml`, `dist/` y `repo/`).
5. `git push origin main` (publica `repo/` para los clientes Kodi 19–21 suscriptos a `repository.iptv.flowproxy`).

**Trampas conocidas de Kodi 21 en auto-actualización:**

- **Trampa `default="true"` en `settings.xml` (borrado de ajustes):** en Kodi 21, un setting cuyo valor guardado coincide con el default o un cambio de esquema/default puede reinicializarse al actualizar. Nunca hardcodear secretos ni seeds (`initial_settings.json` excluido por `build_zip.py`). Para la bóveda ClearKey de cold-start, `flow_keys.py` copia la bóveda embebida a `profile_dir/flow_keys_vault.json` (`0o600`) el día 1 para que sobreviva a futuras actualizaciones del repo.
- **Trampa `origin=""` en `addons.db`:** un add-on instalado originalmente desde ZIP suelto queda con `origin=""` en la base de datos de Kodi y **no** se auto-actualiza aunque exista un repositorio instalado. Los usuarios deben instalar (o reinstalar una vez) `service.iptv.flowproxy` desde **`repository.iptv.flowproxy`** para fijar `origin="repository.iptv.flowproxy"` y recibir actualizaciones automáticas con verificación SHA-256.

### 3.4 Contrato de despliegue aislado para terceros (cuentas separadas)

Aplica cuando se arma una instalación de FlowProxy para **otra persona/cuenta** (por ejemplo, un amigo en otra red) cuyas sesiones mantiene un coordinador externo del operador. El add-on **no publica** credenciales ni snapshots: solo los descarga y decodifica desde las fuentes configuradas. El operador debe garantizar el aislamiento de punta a punta.

- **Por qué fallan las builds con credenciales estáticas:** incrustar `flow_credentials.json` local (por ejemplo, una credencial `cloud_client`/`WEB` sin fuente remota) funciona hasta que vence o rota el `userDeviceToken`/la sesión; el add-on no puede generar credenciales nuevas por sí solo. Una build para terceros debe usar `flow_credentials_source` remoto (`https://api.github.com/gists/<id>#flow_credentials.dat` o HTTPS) con `flow_credentials_key`, nunca un JSON de credenciales embebido como fuente principal.
- **Aislamiento por destinatario:** cada destinatario debe tener su **propio** Gist secreto/no listado, su **propia** clave de snapshot aleatoria (no la clave fija de bootstrap ni la de otro usuario), su bóveda ClearKey auditada y su propio pipeline/estado en el coordinador (credenciales, caché de sesión, lock, health, log, config Gist y cron separados). El cliente no debe llevar `lan_mirror_url`, Gist, claves, IPs/URLs privadas, credenciales ni archivos de sesión de otro usuario.
- **Settings esperados en una build aislada Flow-only (v2.1.11) y Flow+DGO+vault_key (v2.1.12):** `flow_credentials_source` y `flow_credentials_key` apuntando solo al destinatario; `vault_source` y `vault_key` opcionales (JSON plano o Gist API `#flow_keys_vault.dat` XOR-SHA256) apuntando únicamente a la bóveda auditada del destinatario (o bóveda embebida de cold-start); `lan_mirror_url` vacío; `disney_enabled=false` y `disney_session_source`/`disney_session_key` vacíos; para despliegue Flow-only dejar `enable_dgo_backup=false` y `dgo_*` vacíos, y para despliegue aislado Flow+DGO habilitar `enable_dgo_backup=true` con `dgo_session_source`/`dgo_session_key` y `dgo_keys_source`/`dgo_keys_key` exclusivos del destinatario; `auto_config_pvr=false` cuando el equipo/perfil gestiona PVR manualmente o se valida en modo standalone/plugin sin modificar instancias PVR existentes; `enable_epg=false` y `epg_source` vacío (o snapshot propio posterior); sin `custom_m3u_*` ajenas; sin `resources/data/flow_credentials.json` propio. La bóveda embebida no debe contener datos personales ni URLs privadas.
- **Semántica de snapshots (cliente):** `flow_credentials_source` admite Gist API con fragmento `#filename`, HTTPS directa, ruta local o mirror; `flow_cdntoken.py` importa si falta el JSON local, reintenta pull con cooldown de `300 s` salvo `force`, y vuelve a traer ante `403`/errores M11/`reload`/`maybe_keepalive`. `sync_flow_credentials_snapshot` no pisa credenciales locales más nuevas (`captured_at`) ni reescribe si el núcleo es idéntico. `decode_snapshot_payload` decodifica `.dat` como base64 de XOR con `SHA-256(dat_key)` repetido.
- **Seguridad del `.dat`:** la ofuscación `.dat` actual con la clave fija `BOOTSTRAP_SECRET_KEY` de los scripts de sincronización es **ofuscación compartida, no cifrado fuerte ni por usuario**. Para terceros, el publicador debe usar una clave aleatoria propia (compatible con `flow_credentials_key`) y el Gist debe ser secreto/no listado y exclusivo. Aun así, Gist + clave embebida en el ZIP son material sensible: no debe incluirse en la build ningún token de GitHub ni credencial privada de escritura (`refresh_token` de Disney/DGO).
- **Sin acceso entrante ni mirror para internet:** `lan_mirror_url` solo acepta HTTP a IP privada/loopback; el cliente en otra red debe usar HTTPS/Gist directo. No exponer el mirror LAN a internet ni abrir puertos en el coordinador; el cliente solo descarga saliendo.
- **Responsabilidad del coordinador externo:** mantener la sesión de la cuenta del destinatario (por ejemplo Flow `stationary`: `/session`, `/register`, renovación proactiva de `userDeviceToken` vía EasyLogin y auto-sanación `4110` con JWT cacheado), publicar solo snapshots allowlisted (`flow_credentials.dat`, y en fases posteriores `disney_session.dat`/DGO públicos) y monitorear salud/alertas con etiquetas separadas. El add-on cliente no debe rotar `refresh_token` de Disney+ (`snapshot_reader` por defecto) ni publicar credenciales.
- **Disney+ y DGO en fases separadas:** Disney+ requiere un escritor único (coordinador) que exporte snapshots sin `refresh_token`; los lectores usan `snapshot_reader` con `disney_session_source`/`disney_session_key` propios. Asumir revocaciones periódicas y re-enrolamientos manuales; no prometer desatención total. DGO usa snapshots públicos allowlisted con `dgo_session_source`/`dgo_keys_source` y claves propias; evaluar el riesgo de `device_owner` en múltiples dispositivos antes de habilitar. Xuper TV es otro add-on y no forma parte del ZIP de FlowProxy.
- **Checklist antes de entregar una build aislada:**
  1. Construir desde el ZIP público certificado con un builder aislado (no copiar settings/Gist/claves/vault/credenciales de una build personal).
  2. Verificar `settings.xml` (`default` y `<default>` consistentes) y que todas las fuentes sean exclusivas del destinatario.
  3. Auditar el ZIP completo: cero Gist/claves/IPs/URLs/EPG/credenciales/sesiones del operador, sin JWT/tokens/ClearKey, sin `flow_credentials.json` embebido.
  4. Probar en un perfil Kodi aislado: cold start, descarga/decodificación del snapshot, `/playlist.m3u`, reproducción, recarga tras `403`/cambio de snapshot, comportamiento offline y convivencia PVR sin tocar dispositivos compartidos.
  5. Documentar hash SHA-256, permisos `0600`, tutorial simple, monitoreo y plan de rollback/rotación/limpieza (revocar Gist/clave si termina el préstamo).

---

## 4. Telemetría certificada

### 4.1 PC — Kodi 21.3 (coexistencia PVR) — **19/19 PASS** · certificación base v2.0.0

- Escenario: `coexistence_pc` · Kodi `21.3` · FlowProxy `:18080` · Xuper `:18082`.
- Duración: 33.91 s · Inicio/fin: `2026-11-28T23:27:05`.
- Resultado: **19/19 checks PASS, 0 failed**.
- Cobertura: versión Kodi, arranque limpio (0 SIGABRT), FlowProxy ready (`version=2.0.0`, `status=ok`), Xuper ready (`version=2.0.1`, `status=online`), convivencia PVR dual (Flow `m3uRefreshMode=1`, Xuper `refresh=0`, Disney token vigente), `/playlist.m3u` (360 Flow + 51 MAGMA + Disney, ETag/304, `Cache-Control: no-cache`), EPG oficial Flow sin fuentes prohibidas, rutas `/kodi/live|clear|magma` (302/200/302), `/api/channels` (436 canales), `/disney/status` sin secretos, UI nativa 9 items, reproducción real Flow/MAGMA/Xuper/Disney, higiene `kodi.log` (0 tracebacks, 0 fatal PVR, 0 secrets), colisión de puerto (Flow saltó a `:18110` sin tocar `:18082`).

### 4.2 TV Box ZTE B866v2 — **15/15 PASS** · certificación base v2.0.0

- Dispositivo: `192.168.1.28:5555` · ZTE B866v2 · Amlogic S905X2 (franklin) · ABI `armeabi-v7a` (32-bit userland sobre armv8l) · Android 9 (SDK 28) · Kodi 21.3 · Widevine **L1 (oemcrypto_tz TrustZone)**.
- Hardware: RAM ~1.988 MiB (`MemTotal 2036504 KB`), CMA 656 MiB (`CmaTotal 671744 KB`), `MemAvailable` ~780 MB, SwapFree ~240024 KB.
- FlowProxy v2.0.0 en `:18080` con perfil `auto = balanced`, bóveda ClearKey con 248 claves, rol `snapshot_reader`.
- Xuper Universal v2.0.1 en `:18082` (`status=online`).
- Resultado: **15/15 checks PASS, 0 failed** · Duración: 70.37 s.
- Detalles clave: `/playlist.m3u` Flow 360 + MAGMA 51 + Disney 27 (no-cache, ETag/304); EPG gzip 69932 B → XML 2391838 B; playback real sostenido 12.0 s (Flow ClearKey DASH, MAGMA HLS, Disney+ Widevine snapshot_reader, Xuper Live TV) con `MemAvailable` y `CmaFree` estables; subsistema PVR asentado sin SIGABRT (`pvr_alltv_channels=1527`); `tracebacks=0`, `leaked_secrets=False`, `no_refresh_token=True`, `widevine_level=L1`.
- **Backup certificado**: `~/backups/zte-b866v2/pre-v200-20261128/`.

### 4.3 Release v2.0.2 — robustez de prewarm, concurrencia y EPG

- **Suite completa**: **280 passed**.
- **Bind temprano**: el puerto queda expuesto antes del warmup; snapshot-first sirve playlist/EPG con ETag/304.
- **`prewarm_store`**: acepta `direct_url` públicos limpios (http/https sin usuario ni contraseña), desbloqueando `playlist.m3u` y `prewarm_meta.json` en disco; sigue rechazando JWT/ClearKey/tokens y URLs con credenciales.
- **Consistencia**: `_META_LOCK` serializa payload y metadatos; `_SECRET_RE` ya no marca «Pass» como falso positivo.
- **Concurrencia HTTP**: `BoundedSemaphore(max_workers)` real limita peticiones concurrentes al perfil activo.
- **Diagnóstico**: `/status` expone `profile.subprofile` (`light_linux` visible).
- **EPG**: caché RAM gzip de `/epg.xml.gz` por ruta, `mtime` y tamaño, sin recomprimir el XML completo en cada petición.
- **Perfiles**: CoreELEC/Linux 1 GiB → `light_linux` (8 workers); Android 1 GiB → `light` restrictivo (6 workers, logos locales).
- **Cierre**: servidor y servicio por debajo del presupuesto de 100 ms.
- **Disney+**: regresión de `snapshot_reader` sin rotación de `refresh_token` ni llamadas upstream.
- **Artefacto**: `service.iptv.flowproxy-2.0.2.zip` · 135.125 B · SHA-256 `cb8cf08a6394c70ec07d7761aa88b0893efa2752ee0b5dfa326db39b609ffd7f`.

---

## 5. Estado certificado

| Campo | Valor |
|---|---|
| Add-on | `service.iptv.flowproxy` v2.1.12 ("Flow IPTV Universal") |
| ZIP | `dist/service.iptv.flowproxy-2.1.12.zip` |
| SHA-256 | `7bcc09b6e41ecea3a2c8a65149eea52037cfdced7f3be19b53a457d2bcf25c27` |
| Repo ZIP | `dist/repository.iptv.flowproxy-2.1.0.zip` (`23d1929e0d96e98fc691466aa77f23cbfdfb87af04a943ae318a9e0b496cfc9b`) |
| Tamaño ZIP | 223,809 B |
| Archivos empaquetados | 39 |
| Suite v2.1.12 | 584 passed (`26` test files) |
| PC Kodi 21.3 (base v2.0.0) | 19/19 PASS |
| ZTE B866v2 (base v2.0.0) | 15/15 PASS |
| Secretos filtrados | `false` |

---

*Fin de la documentación técnica (`v2.1.12`).*
