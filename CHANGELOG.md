# Changelog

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
