# Flow IPTV Universal v2.1.12 (`service.iptv.flowproxy`)

**Proxy IPTV local, autónomo y multi-dispositivo para Kodi 19, 20 y 21.**
Resuelve **Flow Telecom Argentina**, la categoría **\[17\] MAGMA**, **\[18\]/\[19\] Disney+ / ESPN en Vivo**, la categoría opt-in **\[20\] DGO BACKUP** y hasta **2 listas M3U externas opt-in**, sirve la **guía EPG oficial de Flow** y ofrece **TV en Vivo directa a 1 clic** sin exigir PVR. Funciona en Windows, Linux, macOS, Android/Android TV (incluido Android TV 14+), CoreELEC/LibreELEC y Raspberry Pi, y convive sin conflictos con **Xuper TV**.

> **Versión:** 2.1.12 · **ID:** `service.iptv.flowproxy` · **Nombre visible:** Flow IPTV Universal
> **Compatibilidad:** Kodi 19 (Matrix), Kodi 20 (Nexus), Kodi 21 (Omega) · Python 3.8 – 3.14

---

## Tabla de contenidos

1. [Visión general](#1-visión-general)
2. [Plataformas y perfiles de hardware](#2-plataformas-y-perfiles-de-hardware)
3. [Instalación y primeros pasos](#3-instalación-y-primeros-pasos)
4. [Convivencia cero-conflictos con Xuper TV](#4-convivencia-cero-conflictos-con-xuper-tv)
5. [Desarrollo, pruebas y empaquetado](#5-desarrollo-pruebas-y-empaquetado)
6. [Solución de problemas](#6-solución-de-problemas)
7. [Estructura del repositorio](#7-estructura-del-repositorio)
8. [Seguridad, privacidad y uso responsable](#8-seguridad-privacidad-y-uso-responsable)

---

## 1. Visión general

Flow IPTV Universal es un **servicio + add-on de video** que se ejecuta dentro de Kodi y publica un **proxy HTTP local** en `127.0.0.1`. El add-on resuelve las señales, las adapta al reproductor y entrega listas M3U, manifiestos DASH/HLS y guía XMLTV sin depender de una PC externa ni de servidores propios.

### 1.1 Ecosistema de contenidos

| Fuente | Categoría | Tecnología | Estado |
|---|---|---|---|
| **Flow Telecom Argentina** | `[01]` a `[16]` | DASH + **ClearKey** con bóveda externa | 360 canales únicos |
| **MAGMA** | `[17]` | HLS **sin DRM** | 53 canales activos (`63` en catálogo, `10` caídos deshabilitados) |
| **Disney+ / ESPN** | `[18]` lineales · `[19]` eventos | HLS + **Widevine** | Catálogo dinámico |
| **DGO BACKUP** *(opt-in)* | `[20]` | DASH **ClearKey-first** + FAST HLS | 107 canales (`89` DASH + `18` HLS) |
| **Listas M3U externas** *(opt-in)* | Personalizable (2 slots) | HLS / HTTP directo sin DRM | Sanitizado, deduplicado, carga en background |
| **Guía EPG** | — | XMLTV oficial de Flow | Streaming por bloques |

#### Flow Telecom Argentina — 360 canales únicos

- **16 categorías** numeradas de `[01]` a `[16]`: Canales de Aire, 60 FPS – Alta Fluidez, Deportes, Noticias, Cine y Series, Infantiles, Documentales y Cultura, Entretenimiento y Variedades, Música, Regionales e Interior, Internacionales, Uruguay, Paraguay, Radios, Eventos y Adultos (+18).
- **6 señales 60 FPS** dentro de `[02]`, pensadas para deportes y eventos de alta fluidez.
- **9 señales de México**, entre ellas Canal 5 MX, Las Estrellas, Novelas Televisa, TUDN, Zona TUDN y las variantes de Fox Sports México.
- Reproducción DASH mediante `inputstream.adaptive` y **ClearKey** resuelto localmente.
- La ruta **`/kodi/clear/<slug>.mpd`** entrega un manifiesto MPD reescrito, **sin `ContentProtection`**, para que Kodi reciba el contenido ya descifrable con la clave correspondiente.
- La ruta **`/kodi/live/<slug>.mpd`** responde con redirección `302` al manifiesto DASH original cuando se requiere el flujo directo.

> **Bóveda ClearKey externa y auto-actualizable (`vault_source` + `vault_key`):** las claves **no viven en el repositorio ni dentro del ZIP**. Se importan en tiempo de ejecución desde un archivo local o una URL HTTPS/Gist API (JSON plano o `.dat` XOR-SHA256 con la clave opcional `vault_key`), se guardan de forma atómica (`0600`) en el perfil privado del add-on con ETag `304` y sincronización periódica cada 6 h (además de `POST /sync`), y caen al fallback embebido local (`resources/data/flow_keys_vault.json`) si está presente en un arranque en frío offline. El paquete distribuible excluye explícitamente `flow_keys_vault.json` y cualquier material sensible.

#### \[17\] MAGMA — 53 canales activos HLS sin DRM

- 53 canales activos (incluidos 12 Cine 24/7; 10 señales caídas deshabilitadas) de entretenimiento, series, infantil y música, servidos por **HLS**.
- No requieren Widevine ni ClearKey.
- Se pueden desactivar desde **Ajustes → Canales y Calidad → Habilitar categoría \[17\] MAGMA**.
- La ruta **`/kodi/magma/<slug>.m3u8`** responde con `302` al manifiesto HLS resuelto.

#### \[18\] / \[19\] Disney+ / ESPN — Widevine

- **\[18\] Disney+ / ESPN**: canales lineales.
- **\[19\] Disney+ Eventos**: eventos en vivo.
- Catálogo obtenido con la **API Explore v1.20** de Disney+ (sets lineales y eventos).
- Reproducción HLS protegida con **Widevine** a través del CDM del dispositivo y `inputstream.adaptive`; el add-on **no incluye claves Widevine**.
- Resolución, FPS y selector de calidad Disney+: todos los perfiles usan `maxSlideDuration="15_MIN"`, `frameRates=[60]` por defecto y `stream_selection_type=manual-osd` para exponer `720p60`, `720p30` y `540p` en el OSD de Kodi; los ajustes de Disney+ permiten además elegir explícitamente `720p30` (bajo CPU, `5,5 Mbps` / `30 fps`), `720p` o `1080p`.
- **`PLAYING_STALE_REFRESH_SECONDS=900.0`**: durante una reproducción activa se aplica una ventana de gracia de **900 segundos** antes de refrescar el catálogo, para evitar cortes y micro-pausas. Fuera de reproducción el sondeo es más frecuente.
- **ETag/304** en lista M3U y EPG: si el cliente envía `If-None-Match` y el recurso no cambió, el proxy responde `304 Not Modified` sin reenviar el cuerpo.
- El fragmento XMLTV de Disney+ se inyecta en la guía y se procesa en **bloques de hasta 64 KB**, sin cargar el XMLTV completo en memoria.

#### Guía EPG oficial de Flow

- El add-on genera y sirve **XMLTV oficial de Flow** en `/epg.xml`, `/epg.xml.gz` y `/epg`.
- Se transmite en **bloques de 64 KB** para mantener bajo el uso de memoria en sticks y TV boxes.
- Se refresca con caché controlada y responde `ETag`/`304`.
- El asistente **solo admite la guía oficial de Flow** y rechaza orígenes externos no permitidos.
- El XMLTV puede incluir los canales de Disney+ / ESPN cuando hay sesión activa.

### 1.2 Rutas HTTP locales

Con el servicio activo en el puerto configurado (por defecto `18080`):

| Ruta | Método | Comportamiento |
|---|---|---|
| `/status` · `/health` | GET | Estado, versión, puerto, perfil, DRM, contadores y `flow_auth` (sesión M11 / `cdntoken v2`) |
| `/playlist.m3u` | GET | Lista M3U con Flow + MAGMA + Disney+ si hay sesión; `ETag`/`304` |
| `/api/channels` | GET | Catálogo JSON de canales |
| `/epg.xml` · `/epg.xml.gz` · `/epg` | GET | XMLTV oficial de Flow en streaming; `ETag`/`304` |
| `/kodi/live/<slug>.mpd` | GET | `302` al manifiesto DASH de Flow |
| `/kodi/clear/<slug>.mpd` | GET | `200` con MPD sin `ContentProtection` |
| `/kodi/magma/<slug>.m3u8` | GET | `302` al manifiesto HLS de MAGMA |
| `/disney/status` | GET | Estado Disney+ **sanitizado**, sin tokens ni secretos |
| `/dgo/*` | GET/POST | Endpoints opt-in DGO Backup (`/dgo/status`, `/dgo/manifest/<slug>.mpd`, `/dgo/hls/<slug>.m3u8`, `/dgo/license/<slug>`) |
| `/sync` | POST | Sincroniza catálogo, bóveda Flow remota (`flow_vault_synced`), DGO y EPG |
| `/logo/<slug>` | GET | Logo local en caché |

Verificación rápida desde otro equipo o desde el propio dispositivo:

```bash
curl -s http://127.0.0.1:18080/status
curl -sI http://127.0.0.1:18080/playlist.m3u
curl -s http://127.0.0.1:18080/disney/status
```

### 1.3 Experiencia dentro de Kodi

El menú principal del add-on ofrece:

- **TV en Vivo (Todos los canales)**
- **TV en Vivo por Categorías**
- **Buscar Canal en Vivo**
- **Canales \[17\] MAGMA**
- **Disney+ / ESPN y Eventos en Vivo**
- **Asistente de Configuración Guiada**
- **Estado y Diagnóstico del Sistema**
- **Sincronizar Catálogo, Bóveda y EPG (`/sync`)**
- **Abrir Ajustes del Add-on**

La reproducción se invoca de forma nativa con `plugin://service.iptv.flowproxy/?action=play&source=flow|magma|disney&id=<slug>`. **No se necesita PVR para ver TV en Vivo**: el menú del add-on lista y reproduce los canales directamente.

### 1.4 Novedades destacadas (v2.1.5 – v2.1.12)

- **`v2.1.12` (Bóveda ClearKey Flow auto-actualizable):**
  - Nuevo ajuste opcional oculto `vault_key` y función `sync_flow_keys_vault()` (Gist API `#flow_keys_vault.dat` XOR-SHA256 o JSON HTTPS plano, ETag `304`, rechazo fail-closed de tokens de sesión, protección anti-downgrade y escritura atómica `0600`).
  - Prioridad de carga con `vault_source` HTTPS: caché sincronizada en el perfil y fallback offline a `resources/data/flow_keys_vault.json` si existe; tick periódico no bloqueante cada `6 h` y `"flow_vault_synced"` en `/sync`.

- **`v2.1.11` (Rol Disney+ seguro por defecto):**
  - Las instalaciones limpias arrancan con `disney_session_role = snapshot_reader`: el default está en `resources/settings.xml`, en los fallbacks de runtime (`default.py`, `service.py`, `http_server.py`, `disney/resolver.py`, `disney/session.py`) y en `import_session_from_source()`.
  - El asistente guiado muestra **Lector de snapshot** primero y lo preselecciona; solo se activa `single_writer` (rotación de `refresh_token`) por elección explícita.
  - Actualizar un perfil existente no modifica el rol guardado. Los coordinadores que dependían del viejo default implícito `single_writer` deben conservarlo explícitamente. Flow no tiene rol escritor/lector en el add-on: solo sincroniza el snapshot remoto a su perfil local y nunca publica credenciales; DGO ya era `snapshot_reader` por defecto sin credenciales locales.
- **`v2.1.10` (Headers STV consistentes & Mirror LAN opt-in):**
  - `flow_cdntoken.py` emite `Origin: https://smarttv.app.flow.com.ar` y `x-request-id: Flow|STV|4.44.4|...` cuando `deviceInfo.type == "stationary"`.
  - Nuevo ajuste `lan_mirror_url` (vacío por defecto): descarga snapshots/EPG desde la IP privada/loopback configurada (sin redirects) con *circuit breaker* de `120 s` y fallback transparente a Gist.
- **`v2.1.9` (Android TV 14+ & optimización Stick/CoreELEC):**
  - Carga automática de certificados CA APEX Conscrypt (`/apex/com.android.conscrypt/cacerts`) en Android 14+, escrituras FUSE/*scoped storage* tolerantes y clasificación `balanced` preservada para TV Boxes 4K de `2–4 GiB` (`light` estricto para `<= 1,5 GiB`).
  - Seguridad HTTP: validación SSRF inicial y por redirect + límite gzip streaming `2 MiB` en `custom_m3u`, strip de cabeceras sensibles en redirects cross-host, fallback SSL en `flow_epg` restringido a `ssl.SSLCertVerificationError` y limpieza de cachés tras wake/Doze (`> 60 s`).
  - Rendimiento en `light`: caché M3U acotada a `2` entradas, recarga PVR debounced (`0 -> N`) para M3U externas, hasta `3` reintentos de primer EPG y shutdown acotado.
- **`v2.1.8`:** EPG en primer arranque sin caché vacía (`no-store` en payload sintético + recarga PVR automática), ancla de `Period` sin `@start` (`PT0.000S`) en DGO acotada a `24 h` y soporte opt-in de 2 listas M3U externas (`custom_m3u.py`).
- **`v2.1.7`:** coalescencia de `Period`s MediaTailor SCTE-35 contiguos en DGO para eliminar freezes en cortes publicitarios.
- **`v2.1.6`:** búsqueda ClearKey O(1) por `key_id` para canales `direct_url`.
- **`v2.1.5`:** Disney+ `manual-osd`, opción `720p30`, `15_MIN` y `PvrFullscreenGuard`.
- **Suite de pruebas:** **`584 passed`** (`26` archivos de test).
- **Artefacto certificado:** `dist/service.iptv.flowproxy-2.1.12.zip` · `223,809 B` (`39` files · `ZIP_CLEAN=OK`) · SHA-256 `7bcc09b6e41ecea3a2c8a65149eea52037cfdced7f3be19b53a457d2bcf25c27`.
- **Repositorio auto-update:** `dist/repository.iptv.flowproxy-2.1.0.zip` · SHA-256 `23d1929e0d96e98fc691466aa77f23cbfdfb87af04a943ae318a9e0b496cfc9b`.

---

## 2. Plataformas y perfiles de hardware

### 2.1 Plataformas soportadas

| Plataforma | Estado | Notas |
|---|---|---|
| **Windows 10/11** | Soportado | Detección de RAM vía API del sistema; rutas con `pathlib` |
| **Linux x86_64 / ARM** | Soportado | Lectura de `/proc/meminfo` y detección de arquitectura |
| **macOS Intel / Apple Silicon** | Soportado | Detección de memoria vía `sysctl`; E/S atómica |
| **Android / Android TV** | Soportado | ARM 32/64 bits; permisos de almacenamiento según versión |
| **CoreELEC / LibreELEC** | Soportado | Instalación por SMB/USB; perfiles Light/Balanced |
| **Raspberry Pi** | Soportado | ARMv7/ARMv8; recomendado perfil Light o Balanced |
| **Kodi 19 / 20 / 21** | Soportado | `xbmc.python` 3.0.0; compatibilidad con `InfoTagVideo` y fallback |
| **Python 3.8 – 3.14** | Soportado | Matriz CI en Linux, Windows y macOS |

### 2.2 Perfiles de rendimiento

El add-on detecta **RAM total/disponible, arquitectura, bits, CMA y plataforma** y elige automáticamente el perfil más adecuado. También se puede forzar desde **Ajustes → General y Red → Perfil de rendimiento del dispositivo**.

| Perfil | Cuándo se elige | Resolución Disney+ | Bitrate máx. | Workers HTTP | Logos simultáneos | Caché FHD / M3U |
|---|---|---|---|---|---|---|
| **Auto** | Analiza el hardware y selecciona Light, Balanced o High | Según perfil | Según perfil | Según perfil | Según perfil | Según perfil |
| **Light Android** | ≤ 1,5 GiB de RAM, ARM 32 bits, sticks Android de 1 GiB o CMA < 256 MiB | 720p (60 fps; opc. `720p30`) | 8,5 Mbps (`5,5` en `720p30`) | 6 | 2 | 256 / 6 |
| **Light Linux (`light_linux`)** | CoreELEC/LibreELEC o Linux embebido con ~1 GiB (≤ 1,5 GiB; RAM disponible ≥ 400 MiB o Linux embebido) | 720p (60 fps; opc. `720p30`) | 8,5 Mbps (`5,5` en `720p30`) | 8 | 3 | 256 / 10 |
| **Balanced** | 2–4 GiB en Android TV/ARM; equipos sin clasificación específica | 720p (60 fps) | 8,5 Mbps | 10 | 3 | 512 / 12 |
| **High** | Más de 4 GiB y 64 bits (PC, mini PC, Apple Silicon) | 1080p (60 fps) | 16 Mbps | 16 | 6 | 1024 / 24 |

Ajustes asociados al perfil:

- **Light Android:** prioriza logos locales, 2 descargas de logos simultáneas, 512 KB por logo, 2 llamadas Disney+ concurrentes y pool Flow de 12 hosts / 4 por host.
- **Light Linux (`light_linux`):** detecta CoreELEC/LibreELEC por `/etc/os-release` o `/storage/.kodi`, permite logos remotos, usa 3 logos simultáneos de 1 MB, 2 llamadas Disney+ concurrentes y pool de 12 hosts / 4 por host.
- **Balanced:** permite FHD por perfil, 3 logos simultáneos, 1 MB por logo, 2 llamadas Disney+ concurrentes y pool de 16 hosts / 5 por host.
- **High:** 1080p por defecto, 6 logos simultáneos, 2 MB por logo, 4 llamadas Disney+ concurrentes y pool de 24 hosts / 8 por host.

La detección también contempla **RAM falsificada** en dispositivos de 32 bits que reportan más de 4 GiB; en ese caso se aplica el perfil **Light** para proteger la estabilidad. En TV Boxes Android/ARM de `2048–4096 MiB` con `CmaTotal < 256 MiB` o `avail < 768 MiB` puntual, se mantiene el perfil **Balanced** (reservando **Light** para `<= 1,5 GiB`). El subperfil `light_linux` solo se activa en modo **Auto**; si el usuario fuerza `Light`, se respeta el perfil restrictivo de Android.

---

## 3. Instalación y primeros pasos

### 3.1 Requisitos

- Kodi **19, 20 o 21**.
- Add-on **Inputstream Adaptive** (`inputstream.adaptive`) para DASH/HLS y Widevine.
- Opcional: **PVR IPTV Simple Client** (`pvr.iptvsimple`) si se desea integración con la sección **TV** de Kodi.
- Acceso legítimo a las fuentes que el usuario configure. El add-on **no incluye contenido audiovisual, claves ni credenciales**.

### 3.2 Instalar desde el ZIP

El paquete distribuible es:

```
dist/service.iptv.flowproxy-2.1.11.zip
```

Si aún no está habilitado, active los orígenes desconocidos en Kodi:

**Ajustes (engranaje) → Sistema → Add-ons → Orígenes desconocidos → Activar**

Luego abra:

**Add-ons → Ícono de caja abierta (arriba a la izquierda) → Instalar desde archivo .zip**

#### Windows

1. Copie `service.iptv.flowproxy-2.1.11.zip` a una carpeta accesible, por ejemplo `Descargas` o `C:\Kodi`.
2. En **Instalar desde archivo .zip**, navegue hasta esa carpeta y seleccione el ZIP.
3. Espere la notificación de instalación y habilite el add-on.

#### Linux

1. Copie el ZIP a `~/Descargas` o `~/Downloads`.
2. En **Instalar desde archivo .zip**, entre en **Carpeta de inicio → Descargas** y seleccione el archivo.
3. Confirme la instalación.

#### macOS

1. Descargue el ZIP en `~/Downloads`; evite que Safari lo descomprima automáticamente.
2. En **Instalar desde archivo .zip**, entre en **Carpeta de inicio → Downloads** y elija el `.zip`.
3. Confirme cuando Kodi lo solicite.

#### Android / Android TV

1. Copie el ZIP al almacenamiento interno o a una memoria USB; también puede transferirlo por red local o ADB.
2. En Android 11 o superior, otorgue a Kodi permiso de archivos: **Ajustes de Android → Aplicaciones → Kodi → Permisos → Archivos y contenido multimedia → Permitir siempre**.
3. En Kodi, abra **Instalar desde archivo .zip → Almacenamiento externo** (o la USB), seleccione el ZIP y espere la confirmación.

#### CoreELEC / LibreELEC

1. Copie el ZIP a la carpeta compartida `\\<IP-DEL-EQUIPO>\Downloads` por SMB o a una memoria USB.
2. En Kodi, abra **Instalar desde archivo .zip**, entre en **Carpeta de inicio → downloads** (o la USB) y seleccione el archivo.
3. Espere la notificación de instalación completada.

#### Raspberry Pi

1. Copie el ZIP por SMB/SFTP o mediante una memoria USB.
2. En **Instalar desde archivo .zip**, seleccione la unidad o carpeta donde guardó el archivo.
3. Aguarde la habilitación del add-on.

### 3.3 TV en Vivo directa, sin PVR

Al abrir **Flow IPTV Universal** desde **Add-ons → Add-ons de video**, el menú permite:

1. Entrar a **TV en Vivo (Todos los canales)** o **TV en Vivo por Categorías**.
2. Elegir un canal y reproducirlo al instante.
3. Buscar por nombre con **Buscar Canal en Vivo**.

No hace falta configurar PVR ni reiniciar Kodi. La integración PVR es **opcional** y solo agrega los canales a la sección **TV** del sistema.

### 3.4 Asistente de Configuración Guiada

El asistente se abre desde el menú principal y también puede ejecutarse completo con **Ejecutar Configuración Rápida Completa**. Cada paso acepta **archivo local**, **URL HTTPS** o **omitir**.

#### Paso 1 — Bóveda ClearKey

- Importa la bóveda externa de claves ClearKey desde un archivo JSON o una URL HTTPS.
- Valida el formato antes de guardar y escribe de forma atómica con permisos restringidos.
- Si se usa una URL HTTPS, solo se conserva la URL como origen; **las claves nunca se empaquetan en el ZIP**.
- Al finalizar, ejecuta una sincronización para asociar las claves a los canales.

#### Paso 2 — Sesión / snapshot de Disney+ y rol

- Importa una sesión o snapshot de Disney+ desde archivo local o URL HTTPS.
- **Por defecto el rol es Lector de Snapshot (`snapshot_reader`)**: una instalación limpia nunca rota `refresh_token` salvo que se elija explícitamente **Escritor Único**.
- El add-on **nunca registra tokens** en logs ni los expone en `/disney/status`.

**Escritor Único (`single_writer`) vs Lector de Snapshot (`snapshot_reader`)**

| Rol | Qué hace | Cuándo usarlo |
|---|---|---|
| **Escritor Único** | Es el único equipo autorizado a renovar la sesión. Llama al refresh, **rota el `refresh_token`** y reescribe `disney_session.json` de forma atómica y con bloqueo. | En **un solo dispositivo**: el equipo principal o el que genera los snapshots. |
| **Lector de Snapshot** | Es **solo lectura**. Nunca llama al refresh ni escribe la sesión; lee un snapshot exportado por el escritor y lo recarga cuando cambia. | En **todos los dispositivos secundarios**. |

> **Regla de oro:** nunca configure dos dispositivos como **Escritor Único** con la misma sesión. Dos escritores compiten por el `refresh_token`, lo rotan a la vez y el proveedor invalida la sesión (pérdida de acceso y necesidad de volver a autenticarse). El patrón correcto es **1 escritor + N lectores**.
>
> Si el escritor renueva la sesión, debe **exportar un snapshot nuevo** y distribuirlo a los lectores. Un lector con un snapshot vencido muestra `SNAPSHOT_EXPIRED` y espera un snapshot actualizado; no intenta renovar por su cuenta.

Flujo recomendado:

1. Configure **Escritor Único** en el equipo principal y complete la autenticación.
2. Exporte el snapshot de sesión desde ese equipo.
3. Importe el snapshot como **Lector de Snapshot** en los demás equipos.
4. Cuando el escritor rote la sesión, repita la exportación e importación del snapshot.

#### Paso 3 — Credenciales opcionales de Flow

- Importa credenciales adicionales de Flow si el escenario lo requiere.
- Se guardan en el perfil privado del add-on con permisos restringidos.
- Soporta origen local o URL HTTPS (`flow_credentials_source`); el wizard persiste el origen elegido en `flow_credentials_source` y guarda las credenciales en `flow_credentials.json` con permisos restringidos.
- Este paso es opcional y puede omitirse.

#### Paso 4 — Guía EPG oficial de Flow

- Configura la fuente de guía **oficial de Flow**.
- El asistente **rechaza orígenes externos no permitidos** y muestra un aviso explícito.
- La guía se sirve en streaming por bloques de 64 KB y se mantiene en caché con `ETag`.

#### Paso 5 — Instancia PVR `Flow IPTV`

- Crea o actualiza únicamente la instancia propia llamada **`Flow IPTV`**.
- No sobrescribe listas ni instancias ajenas.
- Es opcional: la TV en Vivo directa funciona sin este paso.

### 3.5 Integración opcional con PVR IPTV Simple

Si desea ver los canales en la sección **TV** de Kodi:

1. Instale **PVR IPTV Simple Client** desde el repositorio oficial de Kodi.
2. Reinicie Kodi.
3. En Flow IPTV Universal, abra **Estado y Diagnóstico → Configurar / Re-aplicar Instancia PVR 'Flow IPTV'**.
4. La instancia `Flow IPTV` apuntará a `http://127.0.0.1:<puerto>/playlist.m3u` y a `http://127.0.0.1:<puerto>/epg.xml.gz`.
5. Con Disney+ activo, el refresco automático de la lista queda activado (modo `1`) con intervalo configurable (15 minutos por defecto); sin sesión Disney+ se usa modo `0`.

El add-on **solo modifica su propia instancia**. Si detecta una instancia ajena, la deja intacta. En Kodi 19 utiliza el archivo `settings.xml` clásico únicamente cuando no pertenece a otro add-on.

### 3.6 Estado y Diagnóstico

La pantalla **Estado y Diagnóstico del Sistema** muestra en segundos:

- Servicio, versión, puerto activo y uptime.
- Perfil de hardware aplicado, plataforma, arquitectura, bits, RAM y CMA.
- Widevine (nivel L1/L3), disponibilidad de ClearKey e `inputstream.adaptive`.
- Claves y slugs cargados en la bóveda.
- Canales Flow, MAGMA, Disney+ lineales, Disney+ eventos y total.
- Origen, edad y frescura de la EPG.
- Estado de Disney+, rol configurado, cantidad de bindings y último refresh.
- Estado de los interruptores principales (MAGMA, Disney+, EPG, logos, calidad).

Acciones disponibles:

- **Ver Resumen Completo de Estado**
- **Sincronizar Catálogo, Bóveda y EPG (`/sync`)**
- **Configurar / Re-aplicar Instancia PVR `Flow IPTV`**
- **Recargar PVR IPTV Simple de Forma Segura** (se niega si hay reproducción activa)
- **Limpiar Cachés en Memoria**
- **Abrir Ajustes del Add-on**

---

## 4. Convivencia cero-conflictos con Xuper TV

Flow IPTV Universal está diseñado para ejecutarse **al mismo tiempo** que `plugin.video.xuper` v2.1.11, sin pisar puertos, instancias PVR, listas ni sesiones.

### 4.1 Puertos y servicios

| Servicio | Add-on | Instancia PVR | Puerto preferido | Fallback | Puertos reservados |
|---|---|---|---|---|---|
| **Flow IPTV** | `service.iptv.flowproxy` 2.1.11 | `Flow IPTV` | `18080` | `18110` – `18130` | No usa `18082` |
| **Xuper TV** | `plugin.video.xuper` 2.1.11 | `Xuper TV` | `18082` | Gestión propia | — |

- Si `18080` está ocupado, FlowProxy prueba de forma secuencial **`18110` a `18130`**.
- El add-on **nunca** toma `18082`, el puerto de Xuper TV, ni los puertos reservados `80`, `443`, `8080`, `9090`, `9777`, `18081` y `18083`–`18102`.
- El puerto activo se publica en `active_port.json` para que el add-on y el PVR lo descubran sin adivinar.
- Si cambia el puerto por colisión, la instancia PVR se re-apunta automáticamente al puerto activo.

### 4.2 Instancias PVR separadas

| Archivo de instancia | Nombre | Lista M3U | EPG | Refresco |
|---|---|---|---|---|
| `instance-settings-N.xml` | **Flow IPTV** | `http://127.0.0.1:18080/playlist.m3u` | `http://127.0.0.1:18080/epg.xml.gz` | `m3uRefreshMode=1` con Disney+ activo |
| `instance-settings-M.xml` | **Xuper TV** | `http://127.0.0.1:18082/playlist.m3u` | Gestión de Xuper | `m3uRefreshMode=0` |

- FlowProxy busca su instancia por el nombre exacto **`Flow IPTV`** y solo actualiza ese archivo.
- **Nunca** toca `instance-settings-1.xml` ni instancias de terceros.
- Xuper TV conserva su propia instancia y su propio refresco.
- Una instancia ajena de prueba permanece intacta.

### 4.3 Garantías verificadas

- Arranque limpio de Kodi 21.3 con ambos add-ons activos.
- FlowProxy en `:18080` y Xuper TV en `:18082` simultáneamente.
- Lista M3U con **360 Flow + 51 MAGMA + Disney+** cuando la sesión está vigente.
- Reproducción real de Flow, MAGMA, Disney+ y Xuper sin conflictos.
- Colisión de puerto: FlowProxy salta a `:18110` y **Xuper TV sigue en `:18082`**.
- `kodi.log` sin tracebacks, sin errores fatales de PVR y sin secretos filtrados.

---

## 5. Desarrollo, pruebas y empaquetado

### 5.1 Ejecutar las pruebas automatizadas

Desde el directorio del add-on:

```bash
cd service.iptv.flowproxy
python3 -m pytest
```

Resultado de referencia de la suite completa:

```
568 passed (25 test files)
```

La suite cubre, entre otros:

- Perfiles de hardware y detección de DRM, incluido el subperfil `light_linux` y su exposición en `/status`.
- Bind temprano, snapshots de prewarm atómicos `0o600`, `direct_url` públicos limpios y consistencia de `_META_LOCK` entre payload y metadatos.
- `_SECRET_RE` sin falsos positivos en «Pass» y rechazo estricto de JWT, ClearKey, tokens y credenciales.
- `BoundedSemaphore(max_workers)` en el servidor HTTP y caché RAM gzip para `/epg.xml.gz`.
- Rutas Flow (con `cdntoken v2` y autenticación CDN vía `flow_cdntoken`), MAGMA y Disney+.
- Bóveda ClearKey y generación de MPD sin `ContentProtection`.
- EPG en streaming y validación de fuentes permitidas.
- Sesión Disney+ con roles **Escritor Único** y **Lector de Snapshot** (sin rotación en `snapshot_reader`).
- Coexistencia PVR multi-instancia y ausencia de doble reload redundante.
- Portabilidad de E/S atómica y compatibilidad Python 3.8–3.14.
- Asistente guiado, UI nativa e i18n (`es_ES` / `en_GB`).
- Ausencia de secretos y de acoplamientos heredados.

También se puede ejecutar desde la raíz del repositorio:

```bash
PYTHONPATH=service.iptv.flowproxy python3 -m pytest -q service.iptv.flowproxy/tests/
```

### 5.2 Empaquetar el ZIP distribuible y el repositorio auto-actualizable (`repository.iptv.flowproxy`)

Desde la raíz del repositorio:

```bash
python3 scripts/build_zip.py
python3 scripts/build_repo.py
python3 scripts/build_repo.py --verify
```

**`scripts/build_zip.py`:**

- Lee `id` y `version` desde `addon.xml` y genera `dist/service.iptv.flowproxy-2.1.12.zip`.
- Incluye todo bajo la raíz `service.iptv.flowproxy/`.
- Excluye `tests/`, `__pycache__/`, `.pytest_cache/`, `*.pyc`, `*.pyo`, `*.bak`, `*.safe`, `*.tmp*`, `.DS_Store`, `Thumbs.db` y listas M3U estáticas.
- Excluye archivos sensibles: `initial_settings.json`, `flow_keys_vault.json`, `disney_session.json`, `disney_bindings.json`, `disney_session.lock`, `flow_credentials.json` y `active_port.json`.
- Verifica integridad con `zf.testzip()`.
- Valida que no haya patrones de secretos (claves ClearKey, JWT, rutas fijas de dispositivo) ni acoplamientos prohibidos.
- Imprime cantidad de archivos, tamaño, **SHA-256** y `STATUS: OK`.

**Instalación y auto-actualización vía `repository.iptv.flowproxy` (v2.1.0):**

- `scripts/build_repo.py` genera el repositorio estático en `repo/` y `dist/repository.iptv.flowproxy-2.1.0.zip` leyendo dinámicamente la versión de `service.iptv.flowproxy/addon.xml`.
- Incluye integridad criptográfica Kodi 21 (`addons.xml.sha256` con `<checksum verify="sha256">`, `<hashes>sha256</hashes>` y sidecars `.sha256` por cada ZIP) manteniendo `addons.xml.md5` por compatibilidad hacia atrás.
- Acepta `--base-url` para mirrors/forks propios y `--verify` para validación *fail-closed* (también ejecutada en GitHub Actions CI).
- **Cómo instalar para recibir auto-updates:**
  1. Instalar `dist/repository.iptv.flowproxy-2.1.0.zip` (o navegar la fuente HTTPS `repo/index.html`).
  2. Instalar **Flow IPTV Universal** *desde el repositorio `Flow IPTV Universal Repository`* (si se instaló antes desde ZIP suelto, Kodi guarda `origin=""` y no auto-actualiza hasta reinstalar desde el repo).
  3. En arranques offline día-1 con bóveda embebida, `flow_keys.py` persiste automáticamente `flow_keys_vault.json` (`0600`) en el perfil del usuario para conservarla en futuras actualizaciones.

### 5.3 Artefacto certificado

| Campo | Valor |
|---|---|
| Add-on | `service.iptv.flowproxy` v2.1.12 |
| ZIP | `dist/service.iptv.flowproxy-2.1.12.zip` |
| Tamaño | 223,809 B (39 files) |
| SHA-256 | `7bcc09b6e41ecea3a2c8a65149eea52037cfdced7f3be19b53a457d2bcf25c27` |
| Repo ZIP | `dist/repository.iptv.flowproxy-2.1.0.zip` |
| Repo SHA-256 | `23d1929e0d96e98fc691466aa77f23cbfdfb87af04a943ae318a9e0b496cfc9b` |
| Pruebas | 584 passed (`26` test files) |

### 5.4 Suites E2E

#### PC — Kodi 21.3 y coexistencia dual

```bash
python3 scripts/e2e/e2e_coexistence_pc.py \
  --flow-zip dist/service.iptv.flowproxy-2.0.8.zip \
  --xuper-zip /ruta/a/plugin.video.xuper-2.0.5.zip \
  --report-out dist/e2e_pc_coexistence_report.json
```

> Los resultados tabulados corresponden a la **certificación base** (FlowProxy v2.0.0 + Xuper v2.0.1). La release v2.0.8 conserva los mismos contratos y añade la suite de 345 pruebas, saneamiento en streaming y en disco de `<icon src="http(s)://...` en EPG (`flow_epg.py`) cuando `local_logos_only=True`, soporte local `{slug}.img` en `_build_m3u_payload()` (`http_server.py`), normalización ClearKey/perfil, caché atómica de `session_jwt` (`flow_session_cache.json`) y reporte `"2.0.8"` en `/status`.

Resultado certificado: **19/19 PASS**.

| Verificación | Resultado |
|---|---|
| Kodi 21.3 activo, arranque limpio | PASS |
| FlowProxy `2.0.0` en `:18080` (base certificada) | PASS |
| Xuper TV `2.0.1` en `:18082` (base certificada) | PASS |
| PVR dual `Flow IPTV` + `Xuper TV` + instancia ajena intacta | PASS |
| `/playlist.m3u`: 360 Flow + 51 MAGMA + Disney+ | PASS |
| `/epg.xml.gz` oficial de Flow, sin fuentes prohibidas | PASS |
| `/kodi/live/<slug>.mpd` → `302` | PASS |
| `/kodi/clear/<slug>.mpd` → `200` sin `ContentProtection` | PASS |
| `/kodi/magma/<slug>.m3u8` → `302` | PASS |
| `/api/channels` → 436 canales | PASS |
| `/disney/status` sanitizado, sin secretos | PASS |
| UI nativa con 9 ítems | PASS |
| Reproducción real Flow, MAGMA, Xuper y Disney+ | PASS |
| `kodi.log` sin tracebacks ni errores fatales | PASS |
| Colisión de puerto: FlowProxy a `:18110`, Xuper intacto en `:18082` | PASS |

Reporte completo: `dist/e2e_pc_coexistence_report.json`.

#### ZTE B866v2 — Android TV / Widevine L1

```bash
python3 scripts/e2e/e2e_zte_b866v2_adb.py
```

Requiere un equipo ZTE B866v2 conectado por ADB y el serial configurado en el script.

Resultado certificado: **15/15 PASS**.

| Dato / verificación | Resultado |
|---|---|
| Equipo | ZTE B866v2 · Amlogic S905X2 · Android 9 |
| Kodi | 21.3 |
| Perfil detectado | `balanced` · 1.988 MiB RAM · 656 MiB CMA |
| Bóveda ClearKey | 248 claves |
| Rol Disney+ | `snapshot_reader` (sin rotar `refresh_token`) |
| PVR | **1.527 canales** asentados sin SIGABRT |
| Widevine | **L1 (oemcrypto_tz TrustZone)** |
| Reproducción Flow ClearKey | 12 s sostenidos |
| Reproducción MAGMA HLS | 12 s sostenidos |
| Reproducción Disney+ Widevine | 12 s sostenidos |
| Reproducción Xuper Live TV | 12 s sostenidos |
| `/playlist.m3u` | 360 Flow + 51 MAGMA + Disney+ |
| `/epg.xml.gz` | 69.932 bytes gzip · 2.391.838 bytes XML |
| `kodi.log` | 0 tracebacks · 0 secretos filtrados |
| Limpieza ADB | `adb forward --remove-all` correcto |

Reporte completo: `dist/e2e_zte_b866v2_report.json`.

### 5.5 Integración continua

El workflow de GitHub Actions ejecuta la suite en matriz de sistemas y versiones de Python (Linux, Windows y macOS; Python 3.8, 3.9, 3.11 y 3.14), con y sin `pycryptodomex`, y valida el empaquetado con `scripts/build_zip.py`.

---

## 6. Solución de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| El servicio no responde en `:18080` | Puerto ocupado | Consulte `active_port.json` o `/status`; el servicio pudo saltar a `18110`–`18130` |
| No aparecen canales | Bóveda no importada o catálogo sin sincronizar | Ejecute el asistente y luego **Sincronizar Catálogo, Bóveda y EPG** |
| Flow no reproduce | Falta `inputstream.adaptive` o la bóveda no tiene la clave del slug | Instale/active Inputstream Adaptive y reimporte la bóveda |
| MAGMA no aparece | Categoría desactivada | Active **Canales y Calidad → Habilitar categoría \[17\] MAGMA** |
| Disney+ muestra `SNAPSHOT_EXPIRED` | El snapshot del lector venció | El escritor debe renovar y exportar un snapshot nuevo; luego reimportarlo |
| Disney+ muestra `REAUTH_REQUIRED` | Sesión invalidada o refresh token rotado por otro escritor | Revise que exista **un solo** Escritor Único y vuelva a autenticar |
| EPG vacía o desactualizada | Guía deshabilitada o fuente no configurada | Active la EPG oficial de Flow, configure la fuente y sincronice |
| PVR duplicado o desactualizado | Instancia re-creada o puerto cambiado | Use **Re-aplicar Instancia PVR `Flow IPTV`**; no renombre las instancias |
| PVR no recarga | Hay reproducción activa | Detenga el video y use **Recargar PVR IPTV Simple de Forma Segura** |
| Kodi 19 no crea instancia | Manejo especial de `settings.xml` | Verifique que el archivo no pertenezca a otro add-on; el add-on no lo sobrescribe |
| Alto consumo en un stick | Perfil inadecuado | Fuerce **Light** y active **Solo logos locales en caché** |

Consejos:

- Mantenga **un solo Escritor Único** de Disney+ por sesión.
- No comparta `disney_session.json` entre escritores.
- No edite manualmente las instancias PVR; use el diagnóstico.
- Revise `kodi.log` ante cualquier fallo; el add-on no escribe tokens ni claves en el log.

---

## 7. Estructura del repositorio

```text
flowproxy-universal/
├── service.iptv.flowproxy/
│   ├── addon.xml
│   ├── default.py
│   ├── service.py
│   ├── icon.png
│   ├── resources/
│   │   ├── settings.xml
│   │   ├── language/
│   │   │   ├── resource.language.es_es/
│   │   │   └── resource.language.en_gb/
│   │   └── lib/
│   │       ├── http_server.py
│   │       ├── flow_proxy.py
│   │       ├── flow_keys.py
│   │       ├── flow_epg.py
│   │       ├── flow_cdntoken.py
│   │       ├── magma_resolver.py
│   │       ├── dgo_resolver.py
│   │       ├── dgo_channels.json
│   │       ├── custom_m3u.py
│   │       ├── snapshot_sync.py
│   │       ├── pvr_provision.py
│   │       ├── pvr_fullscreen_guard.py
│   │       ├── prewarm_store.py
│   │       ├── device_profile.py
│   │       ├── fs_utils.py
│   │       ├── i18n.py
│   │       ├── kodi_rpc.py
│   │       ├── kodi_views.py
│   │       ├── utils.py
│   │       └── disney/
│   └── tests/
├── scripts/
│   ├── build_zip.py
│   └── e2e/
│       ├── e2e_coexistence_pc.py
│       └── e2e_zte_b866v2_adb.py
├── dist/
│   ├── service.iptv.flowproxy-2.1.11.zip
│   ├── e2e_pc_coexistence_report.json
│   └── e2e_zte_b866v2_report.json
├── AGENTS.md
├── CHANGELOG.md
└── README.md
```

---

## 8. Seguridad, privacidad y uso responsable

- **Cero secretos en el repositorio y en el ZIP:** no se incluyen claves ClearKey, tokens, JWT, credenciales ni sesiones.
- **Bóveda ClearKey externa:** se importa en el perfil privado del add-on y se excluye del empaquetado.
- **Credenciales Flow (`flow_credentials.json`):** origen local o URL HTTPS (`flow_credentials_source`); escritura con permisos restringidos y archivo excluido del ZIP.
- **Auth CDN Flow (`cdntoken v2`):** sesión M11 + `cdntoken v2` para `cdn.cvattv.com.ar` / `chromecast.cvattv.com.ar`; `resources/lib/disney/*` intacto.
- **Sesión Disney+ externa:** `disney_session.json` se escribe con permisos restringidos, bloqueo interproceso y reemplazo atómico; nunca se registra en logs.
- **Estado sanitizado:** `/disney/status` solo expone estado, rol, expiración y contadores; jamás tokens.
- **Validación de empaquetado:** `scripts/build_zip.py` falla si detecta patrones de secretos, rutas fijas de dispositivo o acoplamientos prohibidos.
- **EPG oficial:** el asistente solo admite la guía oficial de Flow y rechaza orígenes externos no permitidos.
- **DRM respetado:** el add-on no incluye claves Widevine ni elude el CDM del dispositivo; usa `inputstream.adaptive` y el nivel L1/L3 disponible.
- **Uso personal:** el usuario debe contar con acceso legítimo a las fuentes que configure. El proyecto no distribuye contenido audiovisual, claves ni credenciales.

---

<p align="center">
  <strong>Flow IPTV Universal v2.1.11</strong><br>
  Multi-dispositivo · Multi-SO · Kodi 19–21 · Python 3.8–3.14<br>
  Flow · MAGMA · Disney+ / ESPN · EPG oficial de Flow
</p>
