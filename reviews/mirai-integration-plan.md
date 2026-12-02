# Plan de integración: qué de Mirai aplica a `thetustrat` (y qué no)

- Fecha: 2026-12-01 · Repo: <https://github.com/liusc45/thetustrat> · Fuente estudiada:
  <https://github.com/jgamblin/Mirai-Source-Code> (público, GPL-3.0).
- Autor: opencode (K3.1 Pro). Pensado para revisión de codex/mimo antes de escribir código.

## Estado (2026-12-01, al cierre de esta sesión)

| Pieza | Estado |
|---|---|
| IOCs como funciones (`thetustrat iocs`, MCP `iocs`, `GET /v1/iocs`) + regla YARA + lista de credenciales | **Hecho** — `src/iocs.rs`, `assets/` |
| Escáner de exposición acotado por `scope.toml` (Fase 2, sin fuerza bruta ni loader) | **Hecho** — `src/audit.rs`, `thetustrat audit` |
| Tabla de strings ofuscada por build (Fase 1) | Pendiente |
| `runs list/show/diff`, `iocs` por run, `replay` (Fase 3) | Pendiente |
| Bot, killer, loader, C2 propio, floods | Fuera, por diseño (sección 4) |

Revisiones hechas sobre lo implementado: codex (cinco hallazgos reales sobre el encoder v2,
corregidos) y agy (cinco sobre el audit y el scope, incluido un bypass con `scope.toml` sin
CIDRs, corregidos con test). Ver `reviews/agy-audit-2.md`.

## 0. Aviso de licencia (esto va primero porque acabamos de relicenciar)

`Mirai-Source-Code` es **GPL-3.0** (`LICENSE.md`, 35 KB). `thetustrat` pasó a **MIT** hace un
commit (`76c5c8d`). Consecuencia directa: **copiar código de Mirai al repo reintroduce la
copyleft GPLv3 y obliga a relicenciar todo el proyecto**. Este plan es, por tanto, un estudio
**arquitectónico**: cada reimplementación se escribe desde la especificación y la idea, nunca
desde el original. Si en algún momento hay que mirar una línea concreta de Mirai, se documenta
la referencia en el commit y se revisa la licencia con el usuario antes de escribirla.

## 1. Mapa del código de Mirai (verificado contra el árbol del repo)

| Ruta | Tamaño | Responsabilidad |
|---|---|---|
| `mirai/bot/scanner.c` | 36 KB | escaneo SYN masivo + fuerza bruta telnet con tabla de credenciales; reporta los aciertos al loader |
| `mirai/bot/table.c` + `mirai/tools/enc.c` | 9 KB + 2 KB | tabla de strings (credenciales, C2, rutas) cifrada con XOR de 4 bytes y clave por build |
| `mirai/bot/killer.c` | 16 KB | mata bots competidores y liga puertos para que nadie los reemplace |
| `mirai/bot/attack_{app,gre,tcp,udp}.c` | 90 KB | floods: UDP/VSE/DNS, SYN/ACK, GRE, HTTP (L7) |
| `mirai/bot/main.c`, `rand.c`, `resolv.c`, `util.c` | 33 KB | bot: entrada, PRNG xorshift128, resolver, utilidades, anti-análisis |
| `mirai/cnc/*.go` | 40 KB | C2 en Go: lista de bots, comandos de ataque, API, SQLite (`database.go`), `admin.go` |
| `loader/src/server.c`, `connection.c`, `binary.c` | 44 KB | dropper: sirve los binarios por arquitectura y recibe los reportes del scanner |
| `scripts/cross-compile.sh`, `db.sql` | 5 KB | matriz de cross-compilación (10 arquitecturas) y esquema de la DB |

La unidad mínima que lo sostiene todo: **el loader es el que convierte al scanner en algo
autónomo**. Sin loader no hay autopropagación; sin C2 no hay control; sin floods no hay daño.
Eso define qué se puede y qué no se puede trazer.

## 2. Lo que `thetustrat` ya tiene y Mirai no
| Guardarraíl de Mirai | Contraparte en `thetustrat` |
|---|---|
| Escanea internet aleatorio, sin ningún límite | `scope.toml`: `allowed_cidrs`, `allowed_domains`, `expires_at` (ya implementado, deny-by-default) |
| Reportes que se pierden en memoria | `runs/<id>/manifest.json` con sha256, tool versions y parámetros (trazabilidad de cada ejecución) |
| Clave XOR de 4 bytes fija en la tabla | Seeds deterministas por build (`chainxor` v2) + golden vectors + test diferencial contra un modelo independiente |
| Strings en claro en el binario | Pendiente: Fase 1 de este plan (tabla de strings ofuscada) |
| Sin verificación de artefactos | `verify` con magic bytes, sha256, firma v2/v3, `zipalign` |

## 3. Plan por fases

### Fase 1 — Tabla de strings ofuscada (valor alto, cero capacidad nueva)

**Idea de origen:** `table.c`/`enc.c` (XOR de 4 bytes con clave por build).

**Objetivo:** los artefactos que genera `thetustrat` (los templates C++ del carrier y de los
decoders, los `.rc`, el carrier Flutter) no deben filtrar sus strings en claro: hoy `carrier.cpp`
y `mmx_decoder.cpp` llevan rutas y nombres visibles en el binario.

- `src/strings.rs`: tabla por artifact (`id` → valor), clave de 4 bytes derivada del master seed
  (misma fuente que `chainxor`, así que un build es reproducible y verificable).
- Transformación en tiempo de compilación: el `.cpp` generado recibe un stub de descifrado
  (~30 líneas: XOR con la clave en un registro + bucle) en vez de los literales.
- Verificación: el `.cpp` renderizado no contiene ninguno de los strings en claro (test sobre
  el texto renderizado), golden vector del par (tabla → blob → tabla), y el stub C++ descifra
  lo mismo que el modelo de Rust (compilador del host, `-D` de selftest, como el decoder v2).
- **No es una capacidad nueva**: no cambia qué hace la herramienta, solo cómo se ve el
  artefacto. Es la misma categoría que `MALLEABLEC2` y el carrier: presentación del artefacto.

### Fase 2 — Auditoría de inventario del laboratorio (scope-first)

**Idea de origen:** `scanner.c` (máquina de estados del escaneo, rate limit, source port
aleatorio, reporte estructurado al "loader").

**Objetivo:** saber qué expone el laboratorio, sin salir del laboratorio. Es un escáner de
inventario, no un bot: **no distribuye payloads, no se autopropaga, no ataca**.

- `thetustrat audit scan [--cidr …]`: escaneo TCP no bloqueante (SYN o connect con timeout) de
  los puertos del lab (23, 22, 80, 443, 8080…), con rate limit, source port aleatorio y un
  tope de hosts.
- **Guardarraíl no negociable:** el destino se valida contra `scope.toml` **en cada conexión**
  (no solo al parsear los argumentos): sin scope no escanea; `expires_at` corto la ejecución;
  el rango se comprueba también contra el `Host`/IP reportados.
- Reporte: JSON con host, puerto, servicio, banner y evidencia, guardado como artefacto del
  manifest (sha256, timestamps) → el mismo formato que el resto del repo.
- **Credenciales: fuera por defecto.** No hay fuerza bruta de credenciales. Si algún día se
  pide, sería un diccionario explícito y auditable (`--credentials <archivo>`), contra hosts del
  scope y con límite de intentos: eso ya lo dan los escáneres de vulnerabilidades; no es un bot.
- **El loader no se implementa**: servir binarios a quien "encontró" es el motor de
  autopropagación y es justo lo que convierte esto en malware autónomo.

### Fase 3 — Trazabilidad de sesiones (el C2 de Mirai, pero honesto)

**Idea de origen:** `cnc/botList.go` + `database.go` (quién está conectado, qué se le pidió).

**Objetivo:** que el historial del lab sea consultable y verificable — la versión *con
hashes* del bot list.

- `thetustrat runs list | show <id> | diff <a> <b>` sobre `output/runs/`: qué se generó, con
  qué tools, y qué cambió entre dos builds (sha256, params, tool versions).
- `thetustrat iocs <run-id> [--yara]`: IOCs del manifest (hashes, rutas, dominios, LHOST/LPORT)
  en JSON y una regla YARA, con mapeo MITRE ATT&CK de la técnica (ej. T1059 para los scripts post).
- `thetustrat replay <run-id>`: re-ejecuta la generación desde el manifest y compara el sha256
  (el determinismo, medido).
- Sin lista de bots ni comandos de ataque: no hay C2 propio que manejar.

## 4. Lo que NO se implementa, y por qué

| Módulo de Mirai | Motivo |
|---|---|
| `attack_{app,gre,tcp,udp}.c` (floods) | Es capacidad de denegación de servicio contra terceros. No existe una versión "de laboratorio" que sea aceptable: el repo no la necesita y Metasploit ya cubre lo similar con menos superficie. |
| `killer.c` | Mata procesos de otros sistemas para LIBERAR puertos. Un orquestador no compite con bots; no aplica. |
| `loader/` completo (servir binarios + recibir reportes) | Es el motor de autopropagación: lo que hace que el escáner "se propague" solo. Es la línea que separa herramienta de malware autónomo. |
| `cnc/*.go` (C2 propio con lista de bots y comandos de ataque) | `thetustrat` usa Metasploit como C2; un C2 propio sería un RAT nuevo sin valor de laboratorio. |
| `mirai/bot/main.c` (watchdog, anti-análisis, `/proc/self`) | Son técnicas de supervivencia de un bot autónomo, no de un generador de artefactos. |

Regla general que resume el plan: **se puede aplicar la ingeniería de Mirai (ofuscación,
inventario, trazabilidad, escaneo con guardarraíles); no se aplica su autonomía (propagación,
control, denegación).**

## 5. Esfuerzo y secuencia

| Fase | Esfuerzo | Depende de |
|---|---|---|
| 1. Tabla de strings | ~1 día | el stub de descifrado reutiliza el patrón del decoder v2 |
| 2. Auditoría del lab | 2-3 días | `scope.toml` (ya existe) + el formato del manifest (ya existe) |
| 3. runs / iocs / replay | ~1 día | solo lectura sobre `output/runs/` |

Secuencia sugerida: Fase 1 → Fase 3 → Fase 2 (la 2 es la que más terreno toca y la que más
conviene tener el guardarraíl ya probado).

## 6. Reglas que no se rompen en ninguna fase (el principio del repo)

1. **Cero falsos positivos**: el escáner no marca un host como "expuesto" sin evidencia (banner
   o handshake registrado), y el reporte lleva la evidencia.
2. **El guardarraíl se comprueba en el punto de uso**, no solo en los argumentos: cada conexión
   pasa por la validación de scope; sin `scope.toml` no hay escaneo.
3. **Nada de strings en claro** en los artefactos (Fase 1).
4. **Trazabilidad**: cada ejecución deja su manifest con sha256, y lo que se reporta se puede
   volver a generar y comparar.
5. **TDD por fase**: test que falla antes del cambio, commit por fase con "por qué, qué, cómo
   lo probé", revisión de codex/mimo antes de integrar (el mismo patrón que el encoder v2, que
   encontró 5 bugs reales).

## 7. Referencias

- `jgamblin/Mirai-Source-Code` (GPL-3.0): <https://github.com/jgamblin/Mirai-Source-Code>
- Metasploit encoder (`shikata_ga_nai`, XOR additive feedback) para el contraste del enfoque
  de ofuscación: <https://github.com/rapid7/metasploit-framework/blob/master/modules/encoders/x86/shikata_ga_nai.rb>
- Diseño de los encoders de este repo: `reviews/encoder-estudio.md`
