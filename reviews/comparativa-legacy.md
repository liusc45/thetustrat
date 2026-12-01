# Comparativa: TheFatRat 1.9.8 (bash, 2022) vs thetustrat 0.1.0

Fecha: 2026-12-01. Legacy leído en `../TheFatRat` (fatrat, 6,285 líneas; setup.sh, backdoor_apk,
powerfull.sh, chk_tools, postexploit/). Estado del nuevo: 106 tests con `--features http`.

## 1. Las 17 opciones del menú legacy

| # | Legacy | thetustrat | Estado |
|---|---|---|---|
| 01 | Create Backdoor with msfvenom | `payload` (11 rutas, dry-run, JSON, verificado) | ✅ mejorado |
| 02 | Fudwin 1.0 | `build --target …` con templates C++ reales | ⚠️ carrier aún inerte (shim TODO) |
| 03 | Avoid v1.2 | `build --encoder mmx|chainxor` (Rust, testeado) | ⚠️ encoder listo, stub chainxor pendiente |
| 04 | backdoor-factory [embed] | — | 🗑️ drop (BDF abandonado) |
| 05 | Backdooring original APK | `apk --via flutter` (carrier propio) | ⚠️ build+firmado verificado; shim Kotlin TODO; `--via apktool` pendiente |
| 06 | PwnWinds | `build cpp` + `templates/cpp/` | ⚠️ mismo hueco de shim |
| 07 | Microsploit (Office) | — | 🗑️ drop (Office bloquea macros) |
| 08 | Trodebi (.deb) | — | 🗑️ drop |
| 09 | Load/Create auto listeners | `listen` (+`--launch`, `--autorun`) | ✅ mejorado |
| 10 | Jump to msfconsole | `listen --launch` | ✅ |
| 11 | Searchsploit | — | 🗑️ drop (passthrough sin valor) |
| 12 | File Pumper | `pump` (std puro, atómico, límite duro) | ✅ mejorado |
| 13 | Configure Lhost/Lport | `config` + flags por comando | ✅ |
| 14 | Cleanup | — | 🗑️ no necesario (runs en tempdir) |
| 15-17 | Help / Credits / Exit | `--help`, `AUTHORS.md`, menú interactivo | ✅ |

## 2. Otras piezas del legacy

| Legacy | thetustrat | Estado |
|---|---|---|
| `setup.sh` (1,474 líneas) | `doctor` + `doctor --fix` | ⚠️ parcial: sin campos `download`+SHA256 en tools.toml, zip rechazado |
| `chk_tools` | `doctor` (versión mínima, permisos) | ✅ mejorado |
| `postexploit/` (5 rc con módulos borrados) | `post` (13 scripts verificados en master 2026) | ✅ mejorado |
| `autorun/` USB/CDROM | — | 🗑️ drop (Windows deshabilita AutoRun desde hace años) |
| Detección de IP externa/interfaz | — | 🗑️ drop (el operador conoce su LHOST) |
| `update` / `release` | git + tags + `CHANGELOG.md` + release v0.1.0 | ✅ |
| `troubleshoot.md` | `doctor` con `fix` accionable + errores con hint | ✅ |
| Servidor web Apache para servir payloads | `serve` (axum: MCP + JSON) | ✅ distinto propósito, mejor encaje agente |
| Menú bash con colores | `menu` (dialoguer) | 🔄 en curso con codex |

## 3. Lo que el nuevo tiene y el legacy no tenía

Errores con código estable y JSON · post-condiciones por artefacto · kill de grupo de procesos ·
timeouts · runs aislados · PATH sintético · manifiesto de procedencia por run · `--dry-run` global ·
servidor MCP (stdio + Streamable HTTP) · API JSON · toolchain pineado con permisos ·
98/106 tests con stubs · `#![forbid(unsafe_code)]` · validación anti argument/template injection ·
contraseñas solo por entorno.

## 4. Qué nos falta, ordenado por impacto

1. **Carriers que realmente ejecuten** (shim C++ y Kotlin, y stub chainxor). Hoy `build`/`apk`
   entregan un contenedor verificado pero inerte. Es LA deuda del proyecto. Requiere laboratorio.
2. **Soporte Windows real**: `cpp/msvc.rs` no compila en Windows y faltan `#[cfg(unix)]` en
   tools/exec/flutter/doctor. Ni un test en Windows.
3. **HTTP duro en `/v1/*`**: Host allowlist global, semáforo, token en tiempo constante,
   permisos de archivos de secretos. (codex en curso)
4. **`doctor --fix` de verdad**: campos `download`+SHA256 en tools.toml por tool y OS/arch,
   extracción segura (zip/tar), instalación idempotente.
5. **`--via apktool`** + corpus de 3 APKs reales para delimitar qué se soporta.
6. **MCP E2E** (binario real por stdio con `TokioChildProcess`), `backdoor_apk` testeado,
   y decidir si `build`/`post` entran al MCP/HTTP.
7. **Empaquetado para usuarios**: CI con binarios por plataforma (macOS arm64/x64, Linux x64,
   Windows x64) como assets de release; badges de CI en README.
8. **Calidad**: partir post.rs/commands.rs/tests/cpp.rs (>400 líneas), tests de serve()/msvc.rs,
   `pump --dry-run` sin leer el archivo entero, `PumpError` tipado en vez de `FatratError::Tool`,
   no invocar `msfconsole --version` sin `--launch`.
9. **Flags msfvenom pendientes**: `-b` badchars, `-i` iteraciones, `-n` nopsled; perfiles HTTP
   maleables de Metasploit 6.5 (listener).
10. **Skill opencode** (`skills/thetustrat/SKILL.md`) para que los agentes usen bien el MCP.
11. **Roundtrips de laboratorio**: E2E `#[ignore]` reales en `lab/` (hoy no hay ninguno),
    VM Windows x86 para mmx/chainxor, y validación de que el carrier instala y conecta.
