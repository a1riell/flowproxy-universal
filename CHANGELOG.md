# Changelog

## [2.1.12] - 2026-12-23

Bóveda ClearKey de Flow con auto-actualización remota cifrada (`.dat` XOR-SHA256 vía `vault_key` o JSON plano), replicando el patrón probado de `snapshot_sync.py` para DGO, con ETag `304`, rechazo fail-closed de material de sesión, protección anti-downgrade, fallback offline de arranque en frío, sincronización periódica cada 6 h e integración en `/sync`.

### Added

- **Ajuste opcional `vault_key` (`resources/settings.xml`, `resources/language/resource.language.{es_es,en_gb}/strings.po`, `scripts/build_zip.py`):**
  - Nuevo `<setting id="vault_key" ... default="" option="hidden"/>` inmediatamente debajo de `vault_source` con etiqueta i18n `#32208` en paridad `es_es`/`en_gb` y validado con default vacío en `SECRET_SETTING_IDS`.
- **`sync_flow_keys_vault()` (`resources/lib/snapshot_sync.py`):**
  - Soporta Gist API (`https://api.github.com/gists/<gid>#flow_keys_vault.dat`) con decodificación XOR-SHA256 `.dat` cuando `dat_key` está definido y JSON HTTPS plano cuando está vacío.
  - ETag `304`, rechazo fail-closed de material de sesión (`refresh_token`, `id_token`, `access_token`, `userDeviceToken`, `profile_token`, `oauth_basic_auth`, `oauth_api_key`), validación estricta de `keys` no vacío (cada entrada un dict con `key` hex de 32 chars), guarda anti-downgrade por `updated_at` (ISO/epoch) o cantidad de claves y escritura atómica `0o600`.
- **Sincronización y fallback offline (`resources/lib/flow_keys.py`):**
  - Cuando `vault_source` inicia con `https://`, `FlowKeyVault` ejecuta `sync_flow_keys_vault()` en modo best-effort hacia `profile_dir/flow_keys_vault.json`, prioriza la caché sincronizada válida y cae al fallback embebido `resources/data/flow_keys_vault.json` en arranque en frío offline.
  - Mantiene compatibilidad total con rutas locales/`special://` y JSON HTTPS plano sin `vault_key`.
  - Nuevo método `FlowKeyVault.sync_remote(force=False) -> bool` para descargar actualizaciones y recargar claves en memoria.
- **Mantenimiento periódico e integración `/sync` (`service.py`, `resources/lib/http_server.py`):**
  - `_tick_flow_vault_maintenance()` cada `6 * 3600` s (no bloqueante, ETag `304`, no-op si `vault_source` no es `https://`).
  - `_handle_sync()` invoca `vault.sync_remote(force=True)` antes de recargar e incluye `"flow_vault_synced": <bool>` en la respuesta JSON.
- **Cobertura nueva (`tests/test_flow_vault_sync.py`):** sync cifrado `.dat` + Gist `#fragment` + ETag `304` + `0600`, JSON plano sin `vault_key`, rechazo de tokens de sesión, anti-downgrade, fallback offline embebido, `sync_remote(force=True)` y `_handle_sync()`.

## [2.1.11] - 2026-12-20

Rol Disney+ seguro por defecto: las instalaciones limpias arrancan como lector de snapshot (`snapshot_reader`) para evitar que un equipo secundario rote `refresh_token` o compita con el escritor único. Coordinación PVR fail-closed con stamp compartido para evitar toggles en paralelo con Xuper TV durante el arranque.

### Fixed

- **Coordinación PVR entre instancias (`resources/lib/kodi_rpc.py`, `service.py`, `http_server.py`):**
  - `reload_iptv_simple()` usa el lock compartido `addon_data/pvr.iptvsimple/.pvr_reload.lock` en modo fail-closed (timeout `15 s`) y escribe/consulta `.pvr_reload.stamp` con cooldown de `20 s` para recargas exitosas de otra instancia (ignora su propio stamp). Expone el resultado opcional en `info["outcome"]`.
  - `FlowProxyHandler` cuenta solicitudes reales de `/playlist.m3u` (`playlist_request_count` en el servidor HTTP, también en la ruta prewarm) para saber si IPTV Simple ya cargó la lista propia.
  - `_repair_cold_start_pvr()` omite la recarga si PVR ya está poblado y la playlist propia fue solicitada (aunque `provision_changed=True`); si hay canales pero ningún pedido propio, espera una gracia corta (`5 s`, abortable) antes de decidir una única recarga.
  - `_on_first_epg_ready()` omite el toggle temprano cuando PVR todavía no pidió la playlist Flow y trata la recarga omitida por cooldown de otra instancia como resuelta, sin programar reintentos tardíos (`30/60/120 s`).
- **Cobertura nueva (`tests/test_ola_pvr_reload_coordination.py`, `test_p22_fast_bind_and_profiles.py`, `test_v219_android14_and_perf.py`, `test_flow_m3u_and_jwt.py`):** lock fail-closed, stamp/cooldown entre instancias, cold start con y sin pedido de playlist, gracia abortable, callback de primer EPG y contador M3U; suite **568 passed**.

### Changed

- **`resources/settings.xml`:** `disney_session_role` pasa a tener default `snapshot_reader`; el lector es la primera opción del selector y `single_writer` queda como elección explícita.
- **Fallbacks de runtime (`default.py`, `service.py`, `http_server.py`, `resources/lib/disney/resolver.py`, `resources/lib/disney/session.py`):** si el ajuste falta o es inválido, el rol efectivo es `snapshot_reader`. El constructor de `DisneySessionManager` y `import_session_from_source()` usan el mismo default seguro.
- **Asistente guiado (`default.py`):** el diálogo de rol muestra **Lector de snapshot** primero y lo preselecciona; en ese modo el importador elimina `refresh_token` y marca `coordinator_managed`.
- **Cobertura nueva (`tests/test_v2111_reader_default.py`):** 5 pruebas verifican el default en `settings.xml`, los fallbacks de sesión y resolver, el importador y el asistente guiado.
- **Compatibilidad:** actualizar un perfil existente no modifica el rol guardado; los coordinadores que dependían del default implícito anterior deben conservar `single_writer` explícitamente. Flow no tiene rol escritor/lector en el add-on: solo sincroniza el snapshot remoto a su perfil local y nunca publica credenciales; DGO ya usaba `snapshot_reader` por defecto sin credenciales locales.
- **Artefacto:** `dist/service.iptv.flowproxy-2.1.11.zip` · 222,111 B · 39 files · SHA-256 `ec3c0a7415e534c93ea12cde3a1db2145aebbbf5dfd1e6dab352f72aa5bab1f8` · suite **568 passed** (25 archivos de test).

## [2.1.10] - 2026-12-18

Coherencia de cabeceras Flow SmartTV (`stationary`) y soporte opt-in de mirror LAN local con fallback automático a GitHub Gist.

### Added / Changed

- **Cabeceras STV consistentes (`resources/lib/flow_cdntoken.py`):**
  - `_is_stationary_credentials()` detecta `deviceInfo.type == "stationary"` y envía `Origin: https://smarttv.app.flow.com.ar`, `Referer: https://smarttv.app.flow.com.ar/` y `x-request-id: Flow|STV|4.44.4|...` en `/users/node/0/api/v1/session` y `/cdntoken/v2/generator` (preservando `Flow|WEB|4.44.1` para credenciales `cloud_client`).
- **Mirror LAN opt-in (`resources/lib/lan_mirror.py`, `snapshot_sync.py`, `flow_epg.py`, `service.py`, `resources/settings.xml`):**
  - Nuevo ajuste `lan_mirror_url` (vacío por defecto): acepta únicamente HTTP sobre IPs privadas o loopback, bloquea redirects (`_NoRedirect`) y aplica circuit breaker (`120 s` de cooldown, reiniciado en `onSettingsChanged`) con fallback transparente al URL remoto/Gist configurado.

## [2.1.9] - 2026-12-15

Optimización de rendimiento/primer arranque para Stick #2 (CoreELEC armv7 981 MiB) y endurecimiento integral para dispositivos Android TV 14 (API 34+) / TV Box 4K bloqueados.

### Added / Hardened (Android TV 14 & Seguridad)

- **Carga de certificados CA APEX Android 14+ (`resources/lib/utils.py`, `resources/lib/disney/session.py`):**
  - `create_verified_ssl_context()` carga `SSL_CERT_FILE`/`SSL_CERT_DIR` y, si `x509_ca == 0`, intenta cargar `/apex/com.android.conscrypt/cacerts`, `/system/etc/security/cacerts` y `/etc/ssl/certs/ca-certificates.crt`.
  - `disney/session.py` pasa explícitamente `context=create_verified_ssl_context()` en ambos `urlopen`.
- **Scoped Storage / FUSE y rutas seguras (`utils.py`, `custom_m3u.py`, `flow_epg.py`, `flow_keys.py`, `flow_cdntoken.py`):**
  - `get_addon_profile_dir()` crea el directorio si hace falta y verifica escritura real con `fs_utils.is_writable_dir()` antes de elegir fallback; `Path.home()` protegido con `(RuntimeError, OSError)` en todos los módulos y rutas `/sdcard/Download` protegidas con `OSError`.
  - `custom_m3u.py` escribe vía `fs_utils.atomic_write_bytes` tolerando fallos de `chmod` sobre FUSE.
- **Clasificación de hardware 4K TV Box (`resources/lib/device_profile.py`):**
  - TV Boxes Android/ARM de `2048–4096 MiB` con `CmaTotal < 256 MiB` o `avail < 768 MiB` puntual ya no se degradan a `light` (`balanced`), manteniendo `light` estricto para dispositivos `<= 1536 MiB` (Stick #2 `981 MiB`).
- **SSRF, gzip bomb y cabeceras cross-host (`custom_m3u.py`, `utils.py`, `flow_epg.py`):**
  - `custom_m3u.py`: descompresión gzip incremental acotada a `max_bytes` (`2 MiB`), validación SSRF inicial y por cada salto de `_SafeRedirectHandler` (bloquea loopback, privadas, link-local/metadata, reservadas y multicast) y lectura en chunks con `stop_event`.
  - `HttpKeepAlivePool.request()`: elimina `Authorization`, `Cookie` y `Proxy-Authorization` en redirects cross-host.
  - `flow_epg.py`: fallback SSL inseguro limitado estrictamente a `ssl.SSLCertVerificationError` (nunca `HTTPError` ni DNS/timeout).
- **Suspensión / Doze (`service.py`):**
  - Detección de salto `wall - mono > 60 s` al despertar de standby para cerrar sockets idle e invalidar cachés Flow/DGO/M3U.

### Changed / Fixed (Stick #2 & UX)

- **Auto-recarga PVR `0 -> N` para M3U externa (`custom_m3u.py`, `service.py`):**
  - `on_slot_updated` invalida caché M3U/snapshot y programa una recarga PVR debounced (`~8 s`) bajo `_PVR_REPAIR_LOCK` cuando un slot pasa de `0` a `N` canales en el primer arranque.
- **Reintentos del primer EPG (`service.py`):**
  - Si `reload_iptv_simple(require_settled=False)` devuelve `False` (ej. reproducción activa o PVR inicializándose), programa hasta 3 reintentos (`30 s`, `60 s`, `120 s`) conscientes de `stop_event`.
- **Caché RAM / CPU / Shutdown (`custom_m3u.py`, `http_server.py`, `flow_epg.py`, `dgo_resolver.py`, `service.py`):**
  - Caché en memoria `(mtime_ns, size, local_logos_only, group)` en `custom_m3u.py`, lectura O(1) de `count` en `/status`, offset `tvg-chno` por slot (`9000` / `10000`), `_m3u_cache_max_entries()` = `2` en `light`, `gc.collect()` solo tras EPG reemplazado, compresión EPG nivel `4`, ancla DGO para `Period` sin `@start` (`PT0.000S`) con cota `24 h`, y shutdown con `custom_m3u.stop()` + join acotado.

## [2.1.8] - 2026-12-15

EPG sin caché vacía en primer arranque, ancla infinita de `Period` en DGO y soporte genérico opt-in para hasta 2 listas M3U externas.

### Added

- **Soporte opt-in de 2 listas M3U externas (`resources/lib/custom_m3u.py`, `resources/settings.xml`, `strings.po`, `resources/lib/http_server.py`):**
  - `CustomM3uManager` y `parse_and_sanitize_custom_m3u()` aceptan únicamente pares `#EXTINF` + `http(s)://`, ignoran `#KODIPROP`/`#EXTVLCOPT` y rutas locales, reescriben `group-title`, deduplican por URL y nombre normalizado, y omiten `tvg-logo` cuando `local_logos_only=true` (Stick #2).
  - Descarga en background single-flight (sin bloquear arranque, `/playlist.m3u` ni `/status`), caché atómica `.m3u` + `.meta.json` y cooldown de `300 s` en error.
  - 6 nuevos settings (`enable_custom_m3u_1/2`, `custom_m3u_1/2_url`, `custom_m3u_1/2_group`) con paridad `default="..."` / `<default>...</default>`.

### Fixed

- **EPG en primer arranque (`resources/lib/http_server.py`, `resources/lib/flow_epg.py`):**
  - `_serve_epg()` y `_send_epg_headers()` devuelven `Cache-Control: no-store, no-cache, must-revalidate` y omiten `304 Not Modified` cuando el payload es sintético (`ext_path is None`), manteniendo `public, max-age=3600` solo cuando existe EPG real en disco.
  - `_download_epg_fallback()` dispara una recarga suave de PVR (`_notify_first_epg_ready`) cuando se descarga el primer EPG real desde cero (reintentable si `reload_iptv_simple` devuelve `False`).
- **Ancla de `Period` infinita en DGO (`resources/lib/dgo_resolver.py`):**
  - `_coalesce_anchors` (LRU 32 entradas bajo `_lock`, limpiado en `clear_caches()`) preserva `Period@id/start`, `AdaptationSet@id` y `SegmentTemplate@presentationTimeOffset` entre refreshes cuando `init`/`media`/`reps`/`KID`/`timescale`/`availabilityTimeOffset` y el invariante `Period@start - pto/timescale <= 50 ms` se mantienen, evitando saltos cuando el `Period[0]` original sale de la ventana DVR de 1 h.

## [2.1.7] - 2026-12-13

Fix del congelamiento de reproducción DGO en pausas publicitarias SCTE-35 multi-`<Period>` de MediaTailor: fusión de `<Period>`s contiguos en MPD dynamic (`da=0`) y corrección de herencia DRM que inyectaba ClearKey espurio en publicidad en claro y subtítulos.

### Fixed

- **Fusión de `<Period>`s contiguos SCTE-35 (`resources/lib/dgo_resolver.py`, `_coalesce_contiguous_periods`):**
  - MediaTailor abre un `<Period>` nuevo al inicio y al fin de cada pausa publicitaria aunque el contenido sea continuo; ISA se congelaba al cruzar esa transición. La nueva rutina fusiona los `<Period>`s adyacentes en uno solo sin alterar la línea de tiempo.
  - Solo fusiona cuando se cumplen **todas** las condiciones: MPD `type="dynamic"` (DGO `da=0`); `startNumber` obligatorio y explícito cuando `media` usa `$Number$`; `startNumber` consecutivo (`prev.startNumber + prev.seg_count == cur.startNumber`); invariante `Period@start - presentationTimeOffset/timescale <= 50 ms`; mismo `availabilityTimeOffset`; primer `<S>` del Period entrante con `t` explícito; continuidad de timeline `abs(prev.end_t - cur.first_t) <= 50 ms`; e idénticos `initialization`, `media`, `Representation@id` y KIDs (`default_KID`/PSSH).
  - La metadata por `<Period>` se calcula una sola vez y se reutiliza, manteniendo el costo **O(N)** apto para el Stick #2.
  - Se eliminan los `<Period>`s absorbidos y se ajusta `Period@duration` cuando ambos Periods la declaran; un Period abierto (sin `duration`) permanece abierto y sigue siendo el Period live tras `_prune_to_live_period`.
  - Se invoca en `_inspect_live_mpd_drm`, `_rewrite_dgo_mpd_root` y `DgoResolver._fetch` antes del pruning.
- **Corrección de `is_prot` en `_rewrite_dgo_mpd_root` (`resources/lib/dgo_resolver.py`):**
  - La detección de DRM heredado ahora distingue `ContentProtection` a nivel `MPD`/`Period` y la asigna solo al `<Period>` que la declara, en lugar de marcar todo `<Period>` sin DRM propio. Un Period publicitario sin cifrar ya no recibe ClearKey espurio por DRM heredado de otro Period.
  - Los `AdaptationSet` de subtítulos/imagen (`contentType="text"`/`"image"` o `mimeType` `text/*`/`application/*`) quedan explícitamente fuera de la inyección de ClearKey aun cuando el Period esté protegido.

### Verified

- **En vivo en `dsports`:** `5 Periods -> 1 Period continuo` con `905` segmentos, reproducción estable tras la pausa publicitaria.
- **Suite completa:** `488 passed` con `pytest -q -W error::SyntaxWarning -W error::FutureWarning`.

## [2.1.6] - 2026-12-10

Lookup O(1) por `key_id` público (default_KID del MPD) para los 10 canales `direct_url` cifrados y documentación del comportamiento de BAMGrid en live.

### Added

- **Lookup de ClearKey por `key_id` (`resources/lib/flow_keys.py`, `resources/lib/slug_mappings.json`, `resources/lib/http_server.py`, `resources/lib/flow_proxy.py`, `default.py`):**
  - Cada entrada `direct_url` cifrada incorpora su `key_id` público (32 hex, sin clave): `dsports-60fps`, `dsports-2-60fps`, `dsports-colombia-60fps`, `cazetv-live-1-60fps`, `cazetv-live-2-60fps`, `fox-one-usa-60fps`, `fox-sports-mexico`, `fox-sports-2-mexico`, `fox-sports-3-mexico` y `fox-sports-premium-mexico`.
  - `FlowKeyVault.get_clearkey_hex_for_channel()` y `get_kodiprop_for_channel()` aceptan `key_id` y lo resuelven directamente contra la bóveda en O(1) antes de los índices por `channel_id`/slug/nombre; el `kid` se normaliza (minúsculas y sin guiones) y solo se acepta si coincide con `[0-9a-f]{32}`. Sin `key_id` o si no existe en la bóveda, se conserva intacto el comportamiento histórico.
  - `/playlist.m3u`, `/api/channels`, `/kodi/clear/*` y `default.play_channel()` emiten `#KODIPROP:inputstream.adaptive.drm_legacy=org.w3.clearkey|<kid>:<key>` para estos canales, omitiendo la propiedad cuando la clave no está disponible en la bóveda.

### Documented

- **BAMGrid y `muxed=true` en live (`resources/lib/disney/contract.py` sin cambios):**
  - Se documenta que Disney+ BAMGrid **ignora** `muxed=true` en reproducción live (el audio sigue entregándose como pista separada), por lo que `contract.py` se mantiene intacto con `"muxed": False`; no se requiere ni se introduce ningún cambio en el contrato.

## [2.1.5] - 2026-12-09

Endurecimiento de reproducción Disney+ BAMGrid (`maxSlideDuration="15_MIN"` por defecto, `frameRates=[60]` por defecto + `stream_selection_type=manual-osd` para selector OSD completo, opción explícita `720p30` de bajo CPU y cierre HTTP en rutas Disney) y guardia *one-shot* de transición a pantalla completa en PVR TV.

### Added

- **Guardia de transición a pantalla completa PVR (`resources/lib/pvr_fullscreen_guard.py`, `service.py`):**
  - Nuevo módulo puro Python 3.8+ `PvrFullscreenGuard` + `create_kodi_player_hook()` que registra canales `pvr://channels/tv/` iniciados desde ventanas launcher (`10000`, `10700`, `10702`, `10703`, `10705`) dentro de los callbacks de `xbmc.Player` sin invocar UI ni JSON-RPC en dichos callbacks.
  - En el bucle principal de `service.py` (`wait_sec = 0.5` cuando está armado, `2` en reposo), tras `SETTLE_DELAY_SEC = 0.6` y dentro de `MAX_WAIT_SEC = 15.0`, verifica en el hilo principal que haya reproducción activa de video PVR, que no esté ya en `fullscreenvideo`, que la ventana siga siendo la de origen, que no haya diálogos bloqueantes ni OSD abiertos y que `pvrplayback.switchtofullscreenchanneltypes` esté en `(1, 3)` (cacheado `300 s`), ejecutando el builtin idempotente `ActivateWindow(fullscreenvideo)` una sola vez si falló la transición automática de Kodi.
- **Opción explícita `720p30` (bajo CPU) en Disney+ (`resources/settings.xml`, `strings.po` `#32149`):**
  - Añadida opción `<option label="32149">720p30</option>` (`HD 30 fps (720p30, low CPU)` / `HD 30 fps (720p30, bajo CPU)`) en `disney_max_resolution` entre `auto` y `720p`, aceptada por `DisneyResolver.refresh_settings()`, `_disney_m3u_lines()` y `resolve_disney_resolution()` / `resolve_disney_fps()` (`("720p", 5_500_000)` y `30 fps`).

### Changed

- **Contrato, selector `manual-osd` y perfiles Disney+ (`resources/lib/disney/contract.py`, `resources/lib/device_profile.py`, `resources/lib/disney/resolver.py`, `resources/lib/http_server.py`, `resources/lib/kodi_views.py`):**
  - `ChromeWebContract.build_playback_payload()` normaliza `frameRates=[30|60]` (`[60]` por defecto) y `maxSlideDuration="15_MIN"` por defecto (aceptando solo `"15_MIN"` o `"4_HOUR"`).
  - `ProfileParams` añade `disney_max_fps: int = 60`; todos los perfiles (`light`, `light_linux`, `balanced`, `high`) usan `disney_max_fps = 60` (`8_500_000 bps` en `light`/`light_linux`/`balanced` a `720p`, `16_000_000 bps` en `high` a `1080p`) para incluir `720p60`, `720p30` y `540p` en el manifiesto cuando `disney_max_resolution` es `auto`/`720p`/`1080p`, reservando `5_500_000 bps` + `30 fps` para la opción explícita `720p30`.
  - `_disney_m3u_lines()` y `configure_live_inputstream()` emiten `stream_selection_type=manual-osd` uniformemente (reemplazando `fixed-res`) para exponer todas las calidades en el selector de video del OSD de Kodi.
  - `BindingRecord` incorpora `resolved_variant: Tuple[str, int]`; `DisneyStreamResolver.resolve_manifest()` acepta `max_fps` y solo reutiliza caché si coincide `(max_resolution, max_fps)`. `DisneyResolver.resolve_stream()` resuelve y pasa `max_fps`, y `refresh_settings()` invalida contextos cacheados al cambiar `disney_max_resolution`.
- **Rutas HTTP Disney+ (`resources/lib/http_server.py`):**
  - `APP_VERSION = "2.1.5"`; `_handle_disney_live()` y `_handle_disney_license()` fuerzan `self.close_connection = True` y cabecera `Connection: close`.

## [2.1.4] - 2026-12-08

Endurecimiento anti-SIGABRT de ciclo de vida PVR (P0-A), resiliencia de sesión y reloj DGO (P1-B), probing FHD Flow (P1-C) y streaming EPG de bajo I/O (P1-D).

### Changed

- **PVR anti-SIGABRT y bootstrap limpio — P0-A (`resources/lib/pvr_provision.py`, `resources/lib/kodi_rpc.py`, `service.py`):**
  - `ProvisionResult` incorpora `reload_needed: bool = False`, activo únicamente cuando `created=True`, cambia `m3uUrl`/`m3uPathType`/`epgUrl`/`epgPathType`, o `kodi_addon_instance_enabled` pasa de `"false"` a `"true"` (normalizar etiquetas ausentes/atributos `default` o cambiar `m3uRefreshIntervalMins` mantiene `reload_needed=False`).
  - `kodi_rpc.pvr_settle_snapshot()` acota `PVR.GetChannels` con `"limits": {"start": 0, "end": 50}` para evitar serializar >1.600 canales en cada sondeo.
  - `_repair_cold_start_pvr()` recibe `provision_changed=prov_res.reload_needed` y `provision_created=prov_res.created`: en instalaciones existentes (`provision_created=False`) respeta `timeout=75.0` y retorna sin recargar si `wait_for_pvr_settle()` devuelve `None`; en Kodi limpio (`provision_created=True`) usa `timeout=20.0` y permite la recarga única si `settled is None` sin reproducción activa ni abort.
  - `_tick_dgo_maintenance()` retorna `now + 15.0` (y omite sondear `xbmcaddon.Addon()` en cada ciclo de 2 s) cuando `enable_dgo_backup` es `False`.
- **DGO sesión, circuit breaker y snapshot sync — P1-B (`resources/lib/dgo_resolver.py`, `resources/lib/snapshot_sync.py`):**
  - `renew_device_session()` calcula margen proporcional al TTL real del JWT (`iat`/`exp`): `min(86400.0, max(1800.0, token_ttl * 0.5))` (y si falta `iat`, usa `86400.0` solo cuando `exp - now > 24 h`, o `7200.0` en caso contrario).
  - `_circuit_state()` ignora y limpia circuitos `transient` obsoletos cuando `(until - now) > 3600.0` (dispositivos sin RTC arrancando en 1970 antes de NTP).
  - `sync_dgo_session_snapshot()` acepta snapshots remotos con `r_exp > l_exp + 300` tras re-enroll aunque `r_gen < l_gen`.
- **Flow FHD probing — P1-C (`resources/lib/flow_proxy.py`):**
  - `FHD_POSITIVE_TTL_SECONDS = 1800.0` y `FHD_NEGATIVE_TTL_SECONDS = 900.0` (conservando el fallback inmediato ante `403` en `fetch_manifest_with_clearkey()`).
  - `_extract_mpd_probe_init_url()` inspecciona el bloque `<AdaptationSet>` completo para priorizar el segmento `initialization` de video sobre audio aunque `<cenc:pssh>` supere 512 bytes.
- **EPG streaming y concurrencia — P1-D (`resources/lib/flow_epg.py`):**
  - `_schedule_epg_refresh()` retorna `False` inmediato sin lanzar hilo ni `gc.collect()` cuando `epg_source` y `REMOTE_EPG_FALLBACK_URL` están vacíos.
  - Ventana `tail_window` ampliada de `32` a `512` bytes, escritura periódica sin `os.fsync` bloqueante en eMMC (`fsync=False`), limpieza de temporales huérfanos `.epg.xml*.tmp-*` (`> 3600 s`) al inicializar y antes de descargar, y exclusión mutua unificada entre `_download_epg_fallback` y `sanitize_existing_epg_files` bajo `_refresh_in_flight`.

## [2.1.3] - 2026-12-08

Actualización de estabilidad, privacidad de repositorio (P1-4), bootstrap PVR en Kodi limpio (P3-4), proxy Magma con nuevos canales Cine 24/7 y mitigación DGO `422 SCLPC`.

### Added

- **Magma proxy y catálogo (`magma_resolver.py`, `magma_channels.json`, `http_server.py`):**
  - Proxy HLS local para señales Magma, incorporación de **12 canales Cine 24/7** y deshabilitación de **10 señales caídas**.
- **Guardia anti-fugas de Gist (`tests/test_no_forbidden_providers_or_secrets.py`):**
  - Escaneo estático sobre `service.iptv.flowproxy/` (excluyendo `tests/`) prohibiendo IDs/URLs personales de Gist y aserción de `flow_epg.REMOTE_EPG_FALLBACK_URL == ""`.

### Changed

- **DGO (`dgo_resolver.py`):**
  - Manejo de **`HTTP 422 SCLPC`** e invalidación condicional de `_stream_cache` (solo purga cuando el `id_token` cambia o las entradas expiran, evitando re-autorizaciones redundantes).
- **Privacidad EPG — P1-4 (`resources/lib/flow_epg.py`):**
  - `REMOTE_EPG_FALLBACK_URL = ""` (cero URLs de Gist personales hardcodeadas en el repositorio público); `_download_epg_fallback()` retorna `None` sin invocar `urlopen` cuando `epg_source` y `REMOTE_EPG_FALLBACK_URL` están vacíos.
- **Bootstrap PVR en Kodi limpio — P3-4 (`resources/lib/pvr_provision.py`, `service.py`):**
  - `_desired()` incluye `"kodi_addon_instance_enabled": "true"`.
  - `_ensure_dependencies_and_settings()` verifica `is_addon_installed("pvr.iptvsimple")`, ejecuta `provision_pvr(...)` **antes** de `ensure_pvr_iptvsimple_enabled()`.
  - `_repair_cold_start_pvr()` acota `wait_for_pvr_settle(...)` a `15.0 s` cuando `provision_changed=True` y ejecuta la recarga única `reload_iptv_simple(..., require_settled=False)` aún cuando `settled is None` (`PVR.GetProperties(["available"]) == false` en primer arranque limpio), preservando el comportamiento conservador cuando `provision_changed=False`.
- **Despliegue Stick #2 (`tvstack/device/i96d11-stick2/04-deploy-universal-addons-coreelec.sh`):**
  - `FLOW_VER="2.1.3"`, resolución dinámica de `epg_source` desde `~/.flow_cache/github_gist_config.json` (con soporte `--epg-source` / `FLOW_EPG_SOURCE` y preservación de `epg_source` existente en el Stick).

## [2.1.2] - 2026-12-06

Hotfix en vivo para cambio de política de validación JWT en Flow CDN (`SA_Live_dash_enc_wl/`).

### Fixed

- **`resources/lib/flow_proxy.py`**:
  - `_probe_fhd_variant()` ahora extrae y verifica el primer segmento `initialization` del MPD `_wl` (`_extract_mpd_probe_init_url()` + `GET Range: bytes=0-63` con `Origin`/`Referer`) antes de promover un canal a `SA_Live_dash_enc_wl/` (1080p). Cuando Flow CDN devuelve `200 OK` en el `.mpd` pero `HTTP 403` en `-init.mp4` por validación estricta del claim `path` del JWT (`SA_Live_dash_enc/` vs `SA_Live_dash_enc_wl/`), hace **fallback automático y transparente a `SA_Live_dash_enc/` (`200 OK`)**; si el edge vuelve a aceptar `_wl`, promociona automáticamente de nuevo a 1080p.
  - `_fhd_cache_key()` incluye el `hostname` del edge (`edge-mix01-bua` vs `edge-mix02-mus`) y los TTLs `FHD_POSITIVE_TTL_SECONDS` / `FHD_NEGATIVE_TTL_SECONDS` pasan a **`300 s`** (`5 min`, alineado con `_CHANNEL_CACHE_MAX_TTL_SECONDS`) para reaccionar en minutos ante cambios de política del CDN.
  - `fetch_manifest_with_clearkey()` invalida `_fhd_cache` y reintenta sobre `SA_Live_dash_enc/` si una URL `_wl` cacheada devuelve `HTTP 403`.
- **`tests/test_v211_audit_fixes.py`**: +3 tests de regresión (`init` `403` -> fallback base, `init` `206` -> promoción `_wl`, aislamiento de caché por edge + `<BaseURL>`, retry `403` en `fetch_manifest_with_clearkey`).

### Tests & Artifact

- **`402 passed` en `7.46 s`** (`0` warnings), AST Python 3.8 & 3.11 OK (`46/46`), prueba en vivo contra Flow CDN desde PC **`4/4 PASS`** (`tyc-sports`, `espn-premium`, `tnt-sports`, `el-trece`: `MPD=200` + `init=206`).
- `dist/service.iptv.flowproxy-2.1.2.zip` · `185,139 B` · `36` files · SHA-256 `a878406015804e9746560c15b845ca2ab6126bf75b64e942f5740d19e70d30f1` (`STATUS: OK`).

### Deploy status

- **Desplegado y verificado en vivo en Stick #2 (`192.168.1.62`)** (`espn-premium`, `tnt-sports`, `tyc-sports` `MPD=200/init=206`; reproducción continua de `ESPN Premium` `720p` `speed=1` sin cortes) y validado en builds privados plug-and-play (Moto G23 limpio + TV Box Android aislado). Pendiente de propagación a PC `~/.kodi` y ZTE B866v2 (`.28`) hasta autorización del usuario.

## [2.1.1] - 2026-12-06

Bloque R9.2: auditoría forense post-mortem y endurecimiento profundo de estabilidad, memoria, concurrencia HTTP, PVR/EPG, DGO y Disney+ en dispositivos de 1 GB RAM (Python 3.8–3.14 / Kodi 19–21).

### Added

- **`tests/test_v211_audit_fixes.py`**: 33 pruebas de regresión offline cubriendo todos los hallazgos P0, P1, P2 y captura en vivo (`pvr_m3u_refresh_mins=120`, strip de `default="true"` en XML v2, guard de prewarm EPG, keep-alive `/logo/*` + `acquire(timeout=0.15)` + `settimeout(0.2)`, bóveda `> 2 MiB` + `/api/clearkey/{slug}`, DGO `snapshot_reader` circuit breaker y parseo XML único, `snapshot_sync.py` aislamiento ETag por `#fragment` + hidratación si falta archivo local, `disney/*` thread safety y protección `refresh_token`, `FlowCdnTokenManager` sin bloqueo de red bajo lock, `HttpKeepAlivePool` `CLOSE_WAIT`, `fromisoformat` Python 3.8–3.10).
- **`http_server.py`**: endpoint liviano `GET /api/clearkey/{slug}` para consulta puntual de claves en `default.py` sin re-parsear el JSON completo de la bóveda en cada clic.

### Changed

- **PVR / EPG / Prewarm (`settings.xml`, `pvr_provision.py`, `http_server.py`, `flow_epg.py`, `prewarm_store.py`):**
  - `pvr_m3u_refresh_mins` pasa a default `120` min (rango `30–720`) y `pvr_provision.py` elimina `default="true"` en XML v2 incluso cuando el texto coincide.
  - `_serve_prewarm_epg` exige `resolver is None` (antes de warmup), omite guardar EPG sintético en disco y lee `_read_meta()` sin cargar/hashear ni descomprimir `6.8 MB` en RAM; `_epg_gzip_cache` deja de pinear el XML descomprimido en RAM y usa `memLevel=5`; `FlowEPGProvider` re-lee settings dinámicos sin quedar congelado.
  - `prewarm_store.py` evita invalidar `playlist.m3u` por `mtime` de `disney_session.json` cada 10 min (solo por cambios de bindings/settings/catálogo).
- **Concurrencia HTTP, locks y shutdown (`http_server.py`, `service.py`, `kodi_rpc.py`, `flow_cdntoken.py`, `flow_proxy.py`, `utils.py`):**
  - `/logo/*` envía `Connection: close` para no saturar los 8 slots de `request_semaphore`; `handle_one_request()` usa `acquire(timeout=0.15)` y `_send_busy_response()` fija `settimeout(0.2)`.
  - Eliminado el 2.º `xbmc.Monitor()` en hilo daemon y bloqueado `executeJSONRPC` durante shutdown en `kodi_rpc.py`; `SHUTDOWN_JOIN_TIMEOUT` ampliado de forma segura sin exceder budget de parada.
  - `FlowCdnTokenManager` libera `_lock` durante I/O de red (10–25 s), corrige el orden del fallback `_read_response_body`, evita disparo global por `403` aislado y baja `_CHANNEL_CACHE_MAX_TTL_SECONDS` de `1800 s` a `300 s` (expiración `tok_<JWT>` ~2 h en `302`).
  - `flow_keys.py`: tope `max_bytes` elevado de `2 MiB` a `8 MiB` y carga inicial diferida a `_warmup()`.
  - `HttpKeepAlivePool` barre sockets en `CLOSE_WAIT`, cachea `create_verified_ssl_context()`, respeta `max_bytes` en `request()`, tolera `ValueError` en `Content-Length` y agrega compatibilidad `fromisoformat` Python 3.8–3.10.
- **DGO & Magma (`dgo_resolver.py`, `snapshot_sync.py`, `magma_resolver.py`, `http_server.py`, `default.py`):**
  - Evitado auto-bloqueo de 1 h del circuit breaker DGO en rol `snapshot_reader`; parseo XML único por refresh de MPD DGO; `renew_device_session(False)` ya no invalida M3U con `fsync` innecesario cada 30 min; corregidos DGO HLS en `/api/channels`, 89 copias redundantes de bóveda/M3U, respeto de `magma_enabled=false` y alineación de `build_status_text()` con `/status`.
  - **`snapshot_sync.py` (captura en vivo Stick #2):** caché `_ETAG_CACHE` indexado por `raw_source` (incluyendo `#filename`) para evitar colisiones `304 Not Modified` entre distintos snapshots del mismo Gist (`#flow_credentials.dat`, `#disney_session.dat`, `#dgo_session_public.dat`, `#dgo_keys_vault.dat`), más bypass de `If-None-Match` cuando el archivo destino aún no existe en disco.
- **Disney+ (`resources/lib/disney/{catalog,epg,resolver,session}.py` — override explícito autorizado por el usuario en Gate #1):**
  - Eliminadas llamadas a `xbmc.Player()` desde hilos worker HTTP/daemons (`catalog.py`), delegando el estado de reproducción al monitor del hilo principal.
  - Resuelto `disney_session_role` / resolución `"auto"` y consolidado el pool HTTP compartido (`resolver.py`); evitado `urlopen()` reteniendo `self._cond` (`session.py`); inyectado `coordinator_managed=True` desde `snapshot_sync.py`.
  - Preservados intactos los roles `single_writer` / `snapshot_reader` y el candado estricto contra publicación/fuga de `refresh_token`.

### Security

- `resources/lib/disney/*`: modificado únicamente bajo autorización humana explícita (`+116/-47` líneas en 4 archivos); aislamiento de `refresh_token` verificado y cubierto por tests.
- `0` secretos en código, documentación ni ZIP.

### Tests & Artifact

- **`399 passed` en `6.49 s`** (`0` warnings), AST Python 3.8 & 3.11 OK (`46` `.py`), revisión adversarial **APROBADA (`0` bloqueadores)**.
- `dist/service.iptv.flowproxy-2.1.1.zip` · `184,059 B` · `36` files · SHA-256 `134fea21470f761ac296b9f6e30ba543191ad64c90fa9befeab1f62b0538fe63` (`STATUS: OK`).

### Deploy status

- **Stick #2 (`192.168.1.62`) certificado en vivo (Bloque R9.2):** backup `/storage/backups/pre-r9-2-stability-20261206/`, `[20] DGO BACKUP` habilitado en rol `snapshot_reader` (`107` ch, `128` claves auto-hidratadas en arranque en frío, `has_rt=False`), `6/6 PASS` multi-fuente (Flow, Disney+ ESPN `720p`, DGO HBO ClearKey `720p`, DGO Tastemade FAST HLS `1080p`, Magma, Xuper Live FFmpeg nativo), soak continuo Flow `1080p` `TyC Sports` (`7 min`, `6` calidades OSD, `84–89 °C`, `MemAvailable 557–561 MiB`, `0` `ActiveAE`/`Traceback`/`403`, `Player.Stop 3.10 ms`) y `7/7` DBs SQLite `ok`. **PC `~/.kodi`**, **Stick #1 (`.61`)** y **ZTE (`.28`)** intactos.

## [2.1.0] - 2026-12-05

Bloque R9.0: reactivación opt-in de **`[20] DGO BACKUP`** (`107` canales live: `89` DASH ClearKey-first + `18` FAST HLS, rol autónomo `device_owner` sin depender de la PC 24/7 + `snapshot_reader`, `0` secretos hardcodeados).

### Added

- **`resources/lib/dgo_resolver.py`**: resolver DGO liviano (Python 3.8+ stdlib puro, `246,9 KiB` steady / `371,2 KiB` pico sobre FlowProxy, `0` imports cuando `enable_dgo_backup=false`). Soporta ClearKey-first vía endpoint local `POST /dgo/license/{slug}` (JSON W3C `{"keys":[{"kty":"oct","kid":"...","k":"..."}],"type":"temporary"}`), fallback Widevine CPIX opcional (`dgo_widevine_fallback=false` por defecto), roles `device_owner` (renovación OAuth autónoma leyendo credenciales `0600` locales, sin PC 24/7 ni *split-brain*) y `snapshot_reader` (rechaza `refresh_token` y `profile_token`).
- **`resources/lib/dgo_channels.json`**: catálogo live verificado `2026-12-05` con los **`107` canales con `isEntitled=true`** (`89` DASH + `18` FAST HLS, incluyendo `HBO`, `HBO 2`, `HBO Family`, `HBO Plus`, `HBO Signature`, `UFC`, `DSPORTS EVENTOS 3/5`, `Goal TV`, `ADN Noticias`), reutilizando `flow_slug`/logos `.img` locales (`61`) y `tvg_id` oficial de `epg.xml` (`95/107`).
- **`snapshot_sync.py`**: `sync_dgo_session_snapshot` (allowlist estricta, rechaza `refresh_token`/`profile_token`/claves OAuth, anti-downgrade por `(token_generation, expires_at, captured_at)` normalizado) y `sync_dgo_keys_vault` (JSON plano o XOR-SHA256 `.dat`).
- **`settings.xml` / `strings.po` (ES/EN `#32138–#32148`)**: categoría `dgo_backup` opt-in (`enable_dgo_backup=false`, `dgo_widevine_fallback=false`, todos los `*_source`/`*_key` con default vacío).
- **`tests/test_dgo_backup.py` / `tests/test_flow_m3u_and_jwt.py`**: 16 pruebas offline + loopback HTTP (lazy-load, anti-CSRF, W3C ClearKey, `device_owner` + circuito 401, `snapshot_reader`, M3U ISA 21.5 `drm_legacy` sin `kid:key`, `manual-osd` obligatorio en Flow + DGO, poda de `Period`s históricos previa a chequeo de KID, tolerancia de períodos clear y `prewarm_store`).

### Changed

- **`http_server.py` / `kodi_views.py` / `dgo_resolver.py` / `prewarm_store.py` / `service.py` / `default.py`**: rutas `/dgo/status`, `/dgo/live/{slug}.{mpd,m3u8}`, `POST /dgo/license/{slug}`, bloque `[20] DGO BACKUP` (`drm_legacy=org.w3.clearkey|{base_url}/dgo/license/{slug}` en DASH y `inputstream.adaptive` en FAST HLS Amagi), `#KODIPROP:inputstream.adaptive.stream_selection_type=manual-osd` **SIEMPRE** en Flow y DGO (y default `manual-osd` en `configure_live_inputstream` manteniendo `fixed-res` en Disney+), poda de `Period`s históricos antes de validar KIDs + soporte de `Period`s clear + `default_KID` por `AdaptationSet` en `dgo_resolver.py`, tick lazy `_tick_dgo_maintenance`, menú condicional `DGO Backup` y allowlist `/(?:disney|dgo)/license/` en `prewarm_store.py`.
- **`scripts/build_zip.py` / `tests/test_no_forbidden_providers_or_secrets.py`**: excepción acotada por ruta exacta **solo para `"dgo"`** (manteniendo bloqueados globalmente `playme`, `sensa`, `telecentro`, `claro`, `epgshare01` e intacto `validate_not_forbidden_epg("dgo")`), exclusiones `dgo_*.json` y `SECRET_SETTING_IDS` ampliados.

### Security

- `resources/lib/disney/*` intacto (`git diff == 0`); `0` secretos en código, docs ni ZIP.

### Tests & Artifact

- **`366 passed` en `6,91 s`** (suite completa).
- `dist/service.iptv.flowproxy-2.1.0.zip` · `177,112 B` · `36` files · SHA-256 `6ebbe57e0d47805a345f12829720b30d24b9ca0c8219fba3b3019fda53e5c8f5` (`STATUS: OK`).

### Deploy status

- **PC Kodi 21.3 (`~/.kodi`, reinstalación limpia solo `flowproxy v2.1.0` + `xuper v2.0.7`) certificado en vivo (`6/6 PASS`, `0` Tracebacks, `0` `ActiveAE`):** bóveda sincronizada a `128` claves (`89/89` DASH live, `0` KIDs faltantes), `manual-osd` verificado en OSD para Flow + DGO (`Cartoon Network` 5 opciones, `El Trece` 6 opciones, `TyC Sports` 6 opciones hasta `1080p`, `HBO` 5 opciones, `Tastemade` FAST HLS 5 opciones hasta `1080p`, `ESPN Premium` Flow 5 opciones) y lanzador `~/.local/share/applications/kodi.desktop` con `--audio-backend=pulseaudio` (fix bug `AESinkPipewire` + Bluetooth A2DP `-89,6 s`); `disney_session.json` intacto.
- **Stick #2 (`.62`), Stick #1 (`.61`) y ZTE (`.28`):** intactos (despliegue diferido hasta aprobación explícita).

## [2.0.9] - 2026-12-03

Bloque R8.8: sesión Flow M11 auto-renovable (keepalive `4 h` + auto-pull en `403/4110`) y fix urgente de calidad (`fixed-res`) y eventos Disney+/ESPN.

### Added

- **`snapshot_sync.py`**: sincronizador clean-room HTTPS con caché ETag (`304`), soporte `api.github.com/gists/<id>#<file>`, decodificación opcional `.dat`, bloqueo estricto contra `refresh_token` en `snapshot_reader` y protección anti-downgrade en `flow_credentials.json`.
- **`settings.xml` / `strings.po` / `build_zip.py`**: claves opcionales `flow_credentials_key` (`#32136`) y `disney_session_key` (`#32137`) con defaults vacíos.

### Changed

- **`prewarm_store.py` / `http_server.py`**: `/playlist.m3u` solo usa snapshot prewarm antes de completar warmup (`resolver is None`); `load_playlist_snapshot()` invalida si `disney_bindings.json`, `disney_session.json` o `settings.xml` son más nuevos; `maybe_refresh_disney_catalog()` invalida caché al cambiar `bindings_version`.
- **`http_server.py` / `kodi_views.py` / `device_profile.py`**: `_disney_m3u_lines` y `configure_live_inputstream` usan `stream_selection_type=fixed-res` + `chooser_resolution_secure_max`; `resolve_disney_resolution` asigna `>= 9,000,000 bps` en `1080p` y `>= 5,500,000 bps` en `720p`.
- **`flow_cdntoken.py` / `flow_proxy.py` / `service.py`**: keepalive M11 cada `4 h` (`maybe_keepalive`), preservación de JWT vigente ante `403`/`429`, backoff con `Retry-After`, auto-pull desde `flow_credentials_source` en `403/4110`, recarga automática si `flow_credentials.json` cambia en disco y pull periódico Disney+ para `snapshot_reader`.

### Security

- `resources/lib/disney/*` intacto (`0` diff); `0` secretos en código, docs ni ZIP.

### Tests & Artifact

- **`350 passed`** (suite completa) + **`32 passed`** tras micro-fix en `service.py`.
- `dist/service.iptv.flowproxy-2.0.9.zip` · `155,475 B` · `34` files · SHA-256 `93079eeac0e3024289e0c50be27a59eef28115ec2cdfae15fe1e39550db81c5d` (`STATUS: OK`).

### Deploy status

- **Stick #2 (`192.168.1.62`) y ZTE B866v2 (`192.168.1.28:5555`) certificados en vivo:** `ESPN (DISNEY+)` `720p` (`h264`, `speed=1`, `59.94 fps` en Stick #2), `24` eventos Disney+ en Stick #2 y `21` en ZTE (`auto-pull` gen `156`, sin `refresh_token`), `TyC Sports 1080p`, `flow_auth` activo.

## [2.0.8] - 2026-12-03

Bloque R8.6 Track 1B: saneamiento en streaming de `<icon>` remotos en EPG y soporte de `{slug}.img` local en M3U.

### Changed

- **`flow_epg.py`**: helpers de streaming `strip_remote_epg_icons()` / `flush_remote_epg_icons()` y `_resolve_strip_remote_icons()` (basado en `local_logos_only` + `device_profile.local_logos_only_default`), recompresión de EPG remoto gzippeado ya saneado en `_download_epg_fallback()`, y método `sanitize_existing_epg_files()` en chunks de 64 KiB con reemplazo atómico e invalidación de caché.
- **`http_server.py`**: `_build_m3u_payload()` emite `tvg-logo` cuando existe `{slug}.img` en `logos/` aunque el canal (Flow o MAGMA) no tenga URL `tvg_logo` remota en metadatos.

### Security

- `resources/lib/disney/*` intacto (`0` cambios); `SECRETS_CHECK=0_HITS` (`0` secretos en código, documentación ni ZIP).

### Tests

- **`345 passed`** (`5.64 s`).

### Artifact

- `dist/service.iptv.flowproxy-2.0.8.zip` · `150,208 B` · `33` files · SHA-256 `edd39e788ff4c7e334f2d6e4c4d8ef4b25ac5912554567bccdec21a01e3cbed6` (`ZIP_CLEAN=OK`).

### Deploy status

- **Certificación en vivo Stick #2 (`192.168.1.62`, R8.6):** `246` logos locales `.img` + `0` iconos remotos en EPG, seguido de reinicio limpio y verificación VPU de 2 minutos en `TyC Sports 1080p` (`3779 frames / 0 drops / 79–83 °C` y `70,0 °C` en reposo).

## [2.0.7] - 2026-12-03

Hotfix R8.1 tras el Test 2 extendido en vivo sobre Stick #2 (`192.168.1.62`), que confirmó `0` errores HTTP `403/404/503` con `cdntoken v2`, pero expuso 3 bugs de ClearKey/perfil/prewarm además de la revocación del device-token M11 (`code=4110`).

### Fixed

- **`flow_proxy.py`**: `_resolve_uncached()` normaliza `playback_rel` de `SA_Live_dash_cenc*` a `SA_Live_dash_enc` cuando `use_cdntoken=True` (alineando los 345 mapeos `cenc` con las ClearKeys activas `SA_Live_dash_enc` de la bóveda y desbloqueando la promoción a 1080p `SA_Live_dash_enc_wl` cuando `prefer_fhd_wl=True`); `fetch_manifest_with_clearkey()` envía `Origin`/`Referer` de Flow y usa búsqueda en bóveda consciente del canal.
- **`flow_keys.py`, `http_server.py`, `default.py`**: ranking por frescura (`non-historical_backup` > `last_verified` > `first_seen`), indexación de slugs con guion y compactos, índice exacto de `channel_id` CDN (`extract_cdn_channel_id()` desde `seed_rel`, desambiguando `espn`/`ESPN2HD` vs `espn-2`/`ESPN2_Arg`), lookups sin locks `get_clearkey_hex_for_channel()` / `get_kodiprop_for_channel()`, `channel_id` no secreto expuesto en `/api/channels`, e `import_vault_from_source()` preserva metadatos seguros (`channel_id`, `name`, `aliases`, `source`, `first_seen`, `last_verified`) eliminando bloat y `clearkey_hex`.
- **`prewarm_store.py`, `http_server.py`**: agregado `invalidate_playlist_snapshot()` invocado por `POST /sync` y `POST /api/cache/clear`, y `load_playlist_snapshot()` auto-invalida cuando `mtime(flow_keys_vault.json) > saved_at`.
- **`flow_cdntoken.py`**: persistencia atómica `0o600` de `session_jwt` válido en `flow_session_cache.json` vinculado al prefijo SHA-256 de `userDeviceToken` (limpiado en `reload()`), y logging sanitizado de `code=...` (ej. `code=4110`) sin registrar cuerpos ni tokens.

### Security

- `resources/lib/disney/*` intacto (`0` cambios); `SECRETS_CHECK=0_HITS`.

### Tests & Verification

- **`340 passed`** (`5.99 s`); simulación de solo lectura contra la bóveda de 1,564 claves de Stick #2 confirmó que **`8/8` canales insignia** resuelven a claves frescas `2026-12-02` y la cobertura total de bóveda subió de **`97/360` a `348/360`**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.7.zip` · `148,019 B` · `33` files · SHA-256 `73dc66782e38cac993438af35b3e15ba8544cc59628c3f51f75bf7a9d3befd38` (`ZIP_CLEAN=OK`).

### Deploy status

- Empaquetado y verificado en host; deploy + suite exhaustiva completa de 6 partes en Stick #2 pausados intencionalmente hasta renovar `userDeviceToken` M11 (`code=4110`) vía Chrome para que Stick #2 preserve su `session_jwt` activo de 26h en RAM.
- **Certificación en vivo Stick #2 (`192.168.1.62`, `2026-12-03`):** M11 `HTTP 200`, deploy `v2.0.7` con backup `/storage/backups/pre-r8-1-20261203/`, `6/6` pruebas + soak 5 min (`1,515` PVR, `8/8` insignia Flow + PVR directo `0` errores, MAGMA/Disney+/Xuper `:18082` OK, pico `68.0 °C`, `14/14` acciones `default.py`, apagado `9s`, `7/7` SQLite `ok`, arranque en frío con `flow_session_cache.json` `0o600`).

## [2.0.6] - 2026-12-02

Hotfix R8 sobre v2.0.5: `cdntoken v2` para el CDN de Flow (raíz del `HTTP 403` global de `NEA-CDN-SW`) y reparación de los botones de acción muertos en la UI nativa.

- **Contexto:** Flow habilitó `CDN_TOKEN=true` en `feature_rc.json`; Varnish (`NEA-CDN-SW`) rechaza con `403` requests anónimos a `cdn.cvattv.com.ar` / `chromecast.cvattv.com.ar`, requiriendo `cdntoken v2` (`GET /cdntoken/v2/generator?path=<normalized_SA_Live_dash_enc_url>` con M11 Bearer `session_jwt`, `Origin`/`Referer` `https://portal.app.flow.com.ar` en seed `302` y edge `.mp4`).

### Added

- **`resources/lib/flow_cdntoken.py`**: `cdntoken v2` con sesión M11 (redirección `307` soportada, parsing de tokens en nivel superior).

### Changed

- **`http_server.py`, `flow_proxy.py`, `service.py`, `addon.xml`, `default.py`**: versión `2.0.6`; `/status` expone `flow_auth`; `/sync` con `reload_credentials`; `/api/cache/clear` con reset de `channel_cache`; fix `_get_epg_ids()` en `/api/channels`.
- **`default.py`**: fix de botones de acción muertos — `_is_plugin_invocation()` acepta handle `-1`, `_end()` omite `endOfDirectory` si `_HANDLE < 0`, `main()` resetea `_HANDLE = -1`, `wizard_credentials()` persiste `flow_credentials_source` vía `import_flow_credentials_from_source()`, `build_status_text()` muestra estado Auth Flow M11.
- **Pipeline iptv-dev-clone**: `scripts/flow_cdntoken.py`; `actualizador_flow_keys.py` (`FLOW_SEEDS`, `EdgePool` aislamiento región ar vs py, `probe_channel_token`, `Cdn302Provider`), `ffmpeg_batch_audit.py` (`_token_redirect`, `probe_channel_token`, preservación `_wl` en `build_manifest_url`), `addon_src/service.iptv.flowproxy/resources/lib/flow_resolver.py`, `harvest_flow_clearkeys.py` y `refresh_iptv_credentials.py`.

### Security

- `resources/lib/disney/*` intacto (`0` cambios); `0` secretos en código, documentación ni ZIP.

### Tests

- **328 passed** en `tests/test_flow_cdntoken_v2.py` + `tests/test_u_fp6_default_ui_and_wizard.py` (`6.39 s`).

### Artifact

- `dist/service.iptv.flowproxy-2.0.6.zip` · 145,890 B · SHA-256 `774704e0fe11da19a90d860528330c65080784cc3c339d21ac8517bb20d3a077`.

## [2.0.5] - 2026-12-02

Hotfix R7.1 sobre v2.0.4: retorno a `302` clásico en `/kodi/live/` y `/flow/live/` para evitar rate-limit `HTTP 403` de `NEA-CDN-SW`, más cooldown de `30 s` en errores `403/429`.

### Changed

- **`/kodi/live/` y `/flow/live/` (`http_server.py`)**: restaurado `302` directo hacia la URL firmada para que `libcurl` de Kodi descargue el MPD sin que Python pollee el CDN cada 2 s.
- **Cooldown anti-martilleo (`flow_proxy.py`)**: si `cdn.cvattv.com.ar` responde `403` o `429`, `FlowProxyResolver` activa un cooldown de `30.0 s` (`_SEED_FORBIDDEN_COOLDOWN_SECONDS`) y falla rápido sin reintentar contra el CDN.
- **Versión (`addon.xml`, `service.py`, `http_server.py`)**: `2.0.5`.

### Security

- `resources/lib/disney/*` intacto (`0` cambios); `0` secretos en código, documentación ni ZIP.

### Tests

- **299 passed**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.5.zip` · 139,458 B · SHA-256 `2fac58e7c00b9c8cad49d83f73244f07383084c1cdb4b690f446cbae51026a7b`.

## [2.0.4] - 2026-12-02

Release Bloque R7: estabilidad >2 h en Flow TV (MPD relay 200 + re-resolve JWT), HTTP no bloqueante, desacoplo de JSON-RPC y snapshots M3U/EPG sin bloqueo de `fsync`.

### Added

- **Relay `200` de MPD vivo (`flow_proxy.py`, `http_server.py`, `utils.py`)**: `rewrite_live_manifest_baseurl()` remueve `<Location>`, preserva `<ContentProtection>` y todos los prefijos XML (`cenc:default_KID`, `cenc:pssh`) y apunta `<BaseURL>` a `HttpResponse.final_url`; `fetch_live_manifest()` re-resuelve 1 vez ante HTTP `401/403/410`. Mantiene `302` para canales `direct_url` no-MPD.
- **Suite `tests/test_r7_soak_and_shutdown.py`**: cobertura de MPD relay `200`, re-resolve en `401/403/410`, `503` no bloqueante, `/status` sin `executeJSONRPC`, allowlist ClearKey en `prewarm_store` y timeout de `flock`.

### Changed

- **Ventana JWT y caché (`flow_proxy.py`)**: `SAFETY_MARGIN_SECONDS = 300.0` y TTL máximo de `_channel_cache` acotado a `1800.0 s`.
- **Servidor HTTP (`http_server.py`)**: `ThreadedHTTPServer.process_request()` usa `_worker_slots.acquire(blocking=False)` devolviendo `503 Retry-After: 1` sin bloquear `accept()` y liberando slots si falla `thread.start()`; `FlowProxyHandler.timeout = 5.0` y `Connection: close` en `/epg.xml*` y `/playlist.m3u`.
- **Desacoplo JSON-RPC y shutdown (`service.py`, `http_server.py`, `kodi_rpc.py`, `pvr_provision.py`)**: `detect_drm_capabilities()` se cachea en `service.py` y nunca se invoca `xbmc.executeJSONRPC` desde HTTP workers; guardas de abort y restauración PVR en `finally`; `LOCK_EX | LOCK_NB` con deadline de `3.0 s` en `pvr_provision.py`.
- **Snapshots (`prewarm_store.py`, `http_server.py`)**: `_SECRET_RE` permite `#KODIPROP` ClearKey y rutas locales `127.0.0.1 /disney/license/`; reparación single-flight y sin `os.fsync` síncrono en el path HTTP de EPG sintético.

### Security

- `resources/lib/disney/*` intacto (`0` cambios); `0` secretos en código, documentación ni ZIP.

### Tests

- **297 passed**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.4.zip` · 139,598 B · SHA-256 `17198cb518b9b6fe062cd1272672029b3c838e155317a8fad889f711cb1eecef`.

## [2.0.3] - 2026-12-02

Release de corrección de reproducción HLS para `[17] MAGMA` y alineación de versión en `/status` sobre v2.0.2.

### Changed

- **Reproducción nativa FFmpeg para `[17] MAGMA` (`http_server.py`)**: eliminadas las directivas `#KODIPROP:inputstream=inputstream.adaptive` y `#KODIPROP:inputstream.adaptive.manifest_type=hls` en `/playlist.m3u` para los canales de MAGMA, delegando el stream HLS sin DRM al demuxer FFmpeg nativo de Kodi y evitando el stall por `OnSegmentChanged: Cannot get the stream sample reader`.
- **Aprovisionamiento PVR `Flow IPTV` (`pvr_provision.py`)**: `_desired()` establece `useInputstreamAdaptiveforHls="false"` en `pvr.iptvsimple`.
- **`APP_VERSION` en `/status` (`http_server.py`)**: actualizado a `"2.0.3"`.

### Fixed

- **Stall en canales `[17] MAGMA` vía PVR**: los streams HLS de MAGMA reproducen de forma fluida con decodificación Amlogic + ALSA y `0` errores `OnSegmentChanged`.
- **Versión en `/status`**: deja de reportar `"2.0.0"` hardcodeado y expone `"2.0.3"`.

### Security

- `resources/lib/disney/*` intacto sin modificaciones; `0` secretos en código, documentación ni ZIP.

### Tests

- **281 passed**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.3.zip` · 135.260 B · SHA-256 `9008d27d0ab7fa3d4991a6dea4a0c4468286f180a140d6121bf2c3fe717515f2`.

## [2.0.2] - 2026-12-02

Release de robustez del snapshot de prewarm, concurrencia HTTP y caché de EPG sobre v2.0.1.

### Added

- **`direct_url` públicos limpios en `prewarm_store`**: `_playlist_safe()` acepta enlaces `http://`/`https://` públicos sin usuario ni contraseña, además de las URLs locales. Esto desbloquea la persistencia de `playlist.m3u` y `prewarm_meta.json` en disco para listas con enlaces directos legítimos, sin relajar el rechazo de JWT, ClearKey, tokens, `Authorization` ni URLs con credenciales embebidas.
- **Caché RAM gzip para `/epg.xml.gz`**: el XMLTV comprimido se memoriza por ruta, `mtime` y tamaño, evitando recomprimir varios megabytes en cada petición; la entrada se invalida sola al cambiar el archivo.
- **Subperfil visible en `/status`**: la respuesta incluye `profile.subprofile`, exponiendo `light_linux` y cualquier subperfil futuro para diagnóstico y automatización.

### Changed

- **`_META_LOCK` cubre payload y metadatos**: la escritura del snapshot y la actualización de `prewarm_meta.json` comparten la misma sección crítica, manteniendo consistentes `saved_at`, ETag, puerto y contadores.
- **`BoundedSemaphore(max_workers)` real**: el servidor HTTP limita efectivamente las peticiones concurrentes al cupo del perfil activo, sin sobrepasar workers ni crear hilos ilimitados.

### Fixed

- **Falso positivo de `_SECRET_RE` en «Pass»**: el nombre de canal o la cadena «Pass» ya no se interpreta como credencial; se conserva la detección de `password=`, `passwd=`, tokens, JWT, ClearKey y cabeceras `Authorization`.
- **Playlist con `direct_url` legítimos descartada**: el snapshot ya no se rechaza por incluir enlaces públicos limpios, por lo que `playlist.m3u` y `prewarm_meta.json` quedan disponibles en disco tras el warmup.

### Security

- Se mantiene el rechazo de secretos (JWT, ClearKey, `refresh_token`, `access_token`, `Authorization`) y de URLs con usuario/contraseña.
- Snapshots atómicos `0o600`; `snapshot_reader` Disney+ sigue sin rotar `refresh_token` ni consultar upstream.
- Sin secretos literales en código, documentación ni ZIP.

### Tests

- **280 passed**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.2.zip` · 135.125 B · SHA-256 `cb8cf08a6394c70ec07d7761aa88b0893efa2752ee0b5dfa326db39b609ffd7f`.

## [2.0.1] - 2026-12-01

Release de rendimiento y estabilidad sobre la base universal v2.0.0.

### Added

- **`prewarm_store.py`**: persistencia atómica de `playlist.m3u`, `epg.xml.gz` y `prewarm_meta.json` con temp + `fsync` + `os.replace`, permisos `0o600`, ETag, edad máxima y validación de puerto. Solo admite URLs locales y rechaza JWT, ClearKey, `refresh_token` y `access_token` literales.
- **Bind temprano <0.5 s**: el servidor HTTP se enlaza antes del warmup (`_warmup()` sigue en segundo plano). Las primeras peticiones de playlist y EPG se sirven desde el snapshot local.
- **Fast-path de snapshots** en `/playlist.m3u`, `/epg.xml` y `/epg.xml.gz` con `ETag`/`304`, sin instanciar resolvers durante el arranque.
- **Subperfil `light_linux`**: CoreELEC/LibreELEC y Linux embebido con ~1 GiB (≤ 1,5 GiB, RAM disponible ≥ 400 MiB) reciben un perfil propio: 1080p/8 Mbps, 8 workers, 3 logos, caché 256/10 y pool 12/4.
- **Suite P22**: bind/cierre rápido, perfiles Linux vs Android, atomicidad `0o600` y regresión de `snapshot_reader`.

### Changed

- **Sin doble reload PVR**: `_repair_cold_start_pvr` omite la recarga si la instancia ya apunta al puerto activo y existe un snapshot válido, evitando doble carga de EPG y microcortes.
- `FlowEPGProvider` acepta `stop_event` y cancela descargas/streaming al apagar; la frescura del snapshot se usa como referencia de edad.
- El servidor HTTP usa hilos daemon por petición en lugar de un `ThreadPoolExecutor` y comparte `stop_event` con el servicio.
- `_StopAwareMonitor` despierta de inmediato ante `stop_event`, sin esperar el timeout de Kodi.

### Fixed

- Cierre bloqueante del servidor y de hilos auxiliares; ahora acotado a **<100 ms** con `join` de 0,1 s.
- Recarga PVR redundante en arranques con instancia ya provisionada y snapshot válido.
- Condición de carrera entre `shutdown` y peticiones en curso mediante `stop_event` y cierre de sockets activos.
- Detección de CoreELEC/LibreELEC sin depender de rutas fijas.

### Security

- Snapshots de prewarm con permisos `0o600` y rechazo de secretos/URLs no locales.
- `snapshot_reader` de Disney+ intacto: no rota `refresh_token` ni consulta upstream.
- Sin secretos literales en código, documentación ni ZIP.

### Tests

- **272 passed**.

### Artifact

- `dist/service.iptv.flowproxy-2.0.1.zip` · 133.788 B · SHA-256 `1fae6c2e8b78960ed4a3473155d88d1697c0c57297311e3560891493df2cc30a`.

## [2.0.0] - 2026-11-28

Versión universal multi-dispositivo / multi-SO para **Kodi 19 (Matrix), Kodi 20 (Nexus) y Kodi 21 (Omega)** en Windows, Linux, macOS, Android TV y CoreELEC. Proxy IPTV local autónomo para Flow, MAGMA y Disney+/ESPN en Vivo, con convivencia sin conflictos junto a Xuper TV.

### Added

#### U-FP-1 — Perfiles adaptativos de hardware y telemetría DRM
- `device_profile.py`: detección multiplataforma de RAM (Windows/macOS/Linux/Android), arquitectura, bits, CPU y SoC; perfiles `Auto/Light/Balanced/High` con parámetros de concurrencia, caché, logos y ancho de banda.
- Anti-RAM falsificada: heurística que detecta memoria reportada inconsistente (32 bits con >=4 GiB, disponible muy inferior al total) y fuerza el perfil `Light`.
- Telemetría DRM: `DrmCapabilities` (Widevine L1/L3, ClearKey, inputstream.adaptive) expuesta en `/status`.
- Aplicación del perfil a Disney+ (resolución/ancho de banda), servidor HTTP (workers), descarga de logos y cachés.

#### U-FP-2 — Aprovisionamiento PVR sin conflictos
- `pvr_provision.py`: instancia dedicada `Flow IPTV` en `pvr.iptvsimple`, con detección de instancias existentes (Flow/Xuper/ajenas) y creación de una nueva instancia sin sobrescribir listas M3U del usuario.
- Soporte para Kodi 19 (`settings.xml`) y Kodi 20/21 (`instance-settings-N.xml`), con actualización idempotente.
- Bloqueo interproceso (fcntl en POSIX, msvcrt en Windows) para aprovisionamiento concurrente seguro.

#### U-FP-3 — Portabilidad multi-SO y E/S atómica
- `fs_utils.py`: E/S atómica (`atomic_write_bytes`, `atomic_write_text`, `atomic_replace_file` con reintentos), `sanitize_filename`, traducción de `special://`, resolución de userdata/profile portables (Windows/macOS/Linux/Android) y detección de directorios escribibles.
- Desacoplamiento de rutas fijas Android/Linux y de `instance-settings-1.xml` (no se asume instancia 1 ni rutas hardcodeadas).
- Locks de archivos en Windows mediante `msvcrt` para escrituras y provisionamiento.

#### U-FP-4 — Compatibilidad Python 3.8-3.14 y HTTP robusto
- Validación AST de todos los módulos de producción con `from __future__ import annotations` (Python 3.8-3.14).
- Evitación de la trampa `HTTPResponse.read(None)` de Python 3.11 en el pool keep-alive (lectura acotada por `max_bytes`, drenaje explícito).
- Drenaje de cuerpos keep-alive y cierre ordenado de pools (`close_http_pools`).
- Puertos dinámicos con lista de puertos prohibidos y fallback automático (evita colisión con Xuper en 18082).
- `kodi_views.py`: vistas compatibles con Kodi 19-21 (`manifest_type` solo en Kodi <21, inputstream.adaptive).

#### U-FP-5 — Sesión Disney+ single-writer / snapshot-reader
- `disney/session.py`: modo `single_writer` (escribe la sesión) vs `snapshot_reader` (solo lectura de snapshot) para coexistencia segura entre instancias.
- Ancho de banda adaptativo Disney+ hasta 1080p según perfil de dispositivo y ajuste de usuario (`auto`/`720p`/`1080p`, `max(8500000, perfil)`).
- `/disney/status` sanitizado, sin tokens ni secretos.

#### U-FP-6 — UI nativa a 1 clic, asistente y diagnóstico
- `default.py`: modo dual (script `sync` y plugin de video); menú nativo "TV en Vivo" sin PVR con categorías, búsqueda y reproducción.
- Asistente de configuración (Wizard) y vista de Diagnóstico (servicio, puerto, versión, uptime, portal activo, seeds, caché de canales, EPG, DoH, backend criptográfico, TMDB, caché en disco).
- Reproducción directa de Flow, MAGMA y Disney+.

#### U-FP-7 — Internacionalización ES/EN
- `i18n.py` + `strings.po` ES/EN con paridad 1:1 (72 entradas) y fallback seguro fuera de Kodi.
- `settings.xml` con etiquetas localizadas mediante `strings.po`.

#### U-FP-8 — API local y seguridad
- `/api/channels`: listado JSON de canales (Flow/Magma/Disney) con filtros `source`, `group` y `q`.
- `/api/cache/clear`: limpieza de caché M3U.
- Guardia anti-CSRF en POST locales (validación de `Origin` contra 127.0.0.1/localhost/::1).

#### U-FP-9 — Tooling, CI y pruebas
- `scripts/build_zip.py`: empaquetado con validaciones de integridad, ausencia de secretos y de acoplamientos heredados, más hash SHA-256.
- `.github/workflows/ci.yml`: matriz Ubuntu/Windows/macOS × Python 3.8/3.9/3.11/3.14 con y sin pycryptodome, más build de ZIP.
- Arneses E2E: PC (`scripts/e2e/e2e_coexistence_pc.py`) y TV Box ZTE B866v2 (`scripts/e2e/e2e_zte_b866v2_adb.py`).
- Suite de 252 tests unitarios.

### Changed
- Desacoplamiento de rutas fijas Android/Linux y de `instance-settings-1.xml` en el aprovisionamiento PVR.
- Ancho de banda adaptativo de Disney+ hasta 1080p según perfil y ajuste de usuario.
- Servidor HTTP: drenaje de keep-alive y cierre ordenado de pools.
- Locks de archivos en Windows mediante `msvcrt` (provisionamiento PVR y escrituras).

### Fixed
- Protección anti-SIGABRT mediante `wait_for_pvr_settle` antes de recargar `pvr.iptvsimple` (espera a que CPVRManager reporte canales poblados y estables).
- Compatibilidad Python 3.8-3.14 (anotaciones futuras y evitación de `HTTPResponse.read(None)` en 3.11).
- Guardia anti-CSRF en POST locales (`/sync`, `/api/cache/clear`).
- Evitación de colisión de puertos (lista de puertos prohibidos y fallback automático).

### Security
- Sin secretos literales en el paquete; ajustes sensibles con default vacío.
- `/disney/status` sanitizado (sin tokens ni secretos).
- Validación de `Origin` en todos los POST locales.

### Certified
- PC Kodi 21.3 (Omega): 19/19 PASS coexistiendo con plugin.video.xuper v2.0.1 (PVR dual "Flow IPTV"/"Xuper TV", 436 canales, reproducción Flow/Magma/Disney+/Xuper, 0 tracebacks, 0 secretos filtrados).
- TV Box ZTE B866v2 (Android 9, Amlogic S905X2, armeabi-v7a 32-bit, Kodi 21.3): 15/15 PASS, 1.527 canales PVR simultáneos, Widevine L1 (oemcrypto_tz TrustZone), reproducción Flow ClearKey DASH, MAGMA HLS y Disney+ Widevine (snapshot_reader).
