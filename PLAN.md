# thetustrat: plan integrado multi-agente

Fecha: 2026-12-01. Base: diagnóstico propio + 5 reviews (MiniMax, GLM, agy, codex, grok)
en `reviews/` + encoder MMX ya implementado + advisor Fable (pendiente, `advisor/`).
Herramienta Rust de orquestación para laboratorio autorizado de red team.
Referencia histórica: `../TheFatRat` (bash 1.9.8, congelado 2022) — NO es un port 1:1.

## 1. Diagnóstico (por qué no port)

- Legacy: evasión teatral 2017 (cadenas shikata "FUD 1000%"), tools bundleadas
  obsoletas (baksmali 2.3.3), APKs precompilados, 6,285 líneas bash con errores
  tragados y éxito sin verificar. Microsploit y backdoor-factory: drop.
- Se reescribe la ORQUESTACIÓN; msfvenom/apktool/mingw/Flutter siguen externos.

## 2. Arquitectura (GLM + agy)

Un crate, feature `mcp`. Regla de oro: **nada por debajo del límite CLI imprime** —
módulos devuelven valores; presentación solo en main.rs (pureza stdio MCP).

```
src/
  main.rs       # clap CLI + único #[tokio::main] (CLI y MCP comparten runtime)
  spec.rs       # PayloadSpec/ListenerSpec tipados; deny_unknown_fields
  exec.rs       # runner ÚNICO: tokio::process, process_group(0), timeout→kill
                # de grupo, pipes capturados, env_clear, PATH sintético, cwd=tempdir
  verify.rs     # post-condiciones: magic MZ/ELF/PK, apksigner verify, imports PE
  msfvenom.rs   # adapter: RouteId cerrado → argv (sin pipelines de encoders)
  apk.rs        # apktool-injection (secundaria) + carrier Flutter (primaria)
  cpp.rs        # templates C++ mingw/MSVC + encoder MMX (Fase 3)
  flutter.rs    # carrier Flutter Android (y desktop opcional, ver §4)
  listener.rs   # .rc via minijinja; msfconsole solo desde CLI, nunca MCP
  doctor.rs     # checks por ruta (versión mínima, no presencia) + --fix solo CLI
  tools.rs      # tools.toml embebido (include_str!), pins + SHA256
  config.rs     # config tipada
  pump.rs       # pumper Rust puro (función pura; spawn_blocking si fs pesado)
  mcp.rs        # feature "mcp": delegación fina, cero lógica de negocio
  mmx.rs        # ✅ IMPLEMENTADO: encoder MMX + 8 tests verdes + clippy limpio
  chainxor.rs   # ✅ IMPLEMENTADO: XOR encadenado con difusión, semilla, 12 tests
  pump.rs       # ✅ IMPLEMENTADO: pumper std puro, atómico, 7 tests
templates/      # .rc.j2 ✅, templates C++, mmx_decoder.cpp (✅), proyecto Flutter
lab/            # Dockerfile Kali-base + Metasploit pineado, compose, E2E --ignored
```

Decisiones clave:
- **Sin trait Adapter prematuro** (regla de tres: Fase 5 con Sliver/Donut).
  Compartir datos: `RunContext { tempdir, out_dir, timeout, deps }`; deps por
  módulo como `const DEPS: &[Tool]`.
- **Errores con código estable** (`thiserror`): `Spec` (field JSON-pointer),
  `MissingTool` (con `fix` ejecutable), `ToolFailed` (argv redactado, exit,
  stderr tail ≤40 líneas/4 KiB con marcador de truncado), `Timeout` (con duración
  "normal" del tool), `VerificationFailed` (expected vs found; artefacto corrupto
  retenido en `runs/<id>/failures/` con cap). Éxito también estructurado:
  `{ artifact: { path, bytes, sha256, kind }, argv }`.

## 3. Robustez y seguridad (agy + GLM)

1. Post-condiciones por artefacto: sin verificación no hay "Done".
2. Validación de frontera: enums cerrados, RFC 1123 para hostname, u16;
   rechazo de `\r\n\0` y prefijo `-` en todo campo no-flag (argument injection);
   sin `extra_args` libres; escapado contextual en templates (un `\n` en un .rc
   inyecta comandos msfconsole).
3. Procesos: ruta absoluta canonicalizada y pineada de cada binario, ownership +
   permisos (`mode & 0o022 == 0`), `env_clear()` + PATH sintético, cwd=tempdir.
4. Toolchain: tools.toml embebido, HTTPS + SHA256 + firma del proveedor, anti
   Zip-Slip al extraer, flutter pineado por versión exacta (se auto-muta).
5. Confinamiento MCP: canonicalize + O_NOFOLLOW (Path::starts_with no basta),
   `out` como nombre de archivo jamás ruta; semáforo 1-2 builds; timeouts con
   kill de grupo; pump con tope duro de bytes.
6. Secretos: keystores fuera del repo (`~/.config/thetustrat/`, 0700) o efímeros
   por run; `secrecy`+`zeroize`; NUNCA `--ks-pass pass:` por argv (visible en
   /proc y logs) → `--ks-pass file:`/`env:` con archivo 0600 temporal; redactor
   de argv/stderr antes de logs y respuestas MCP.
7. MCP nunca ejecuta: sin msfconsole, sin `doctor --fix`, sin `pump` (disco).
8. Tests: unit spec→argv (golden, la capa más valiosa); stubs con PATH/HOME
   controlados (éxito, vacío→VerificationFailed, exit≠0→ToolFailed, sleep→
   Timeout, ausente→MissingTool, hijo-huerfano→kill de grupo); MCP duplex
   in-memory + E2E `TokioChildProcess` con `CARGO_BIN_EXE_thetustrat` (pureza stdio);
   E2E real `--ignored` solo en contenedor de laboratorio con Metasploit pineado
   (msfvenom es oráculo móvil: doctor verifica su versión).

## 4. Builders

### 4a. Flutter — carrier Android (ruta primaria APK; MiniMax verificado upstream)

- Template: `flutter create --platforms=android`; UI Dart benigna + shim Kotlin
  (mejor como plugin federado `packages/thetustrat_loader/`). `MethodChannel` fijo.
- **Pins (Flutter 3.50.1)**: Gradle 9.5.0 (+`distributionSha256Sum` en wrapper),
  AGP 9.3.1, Kotlin 2.4.20, compile/targetSdk 36, minSdk 24, NDK 28.2.13676358,
  **JDK 17 Temurin pineado** (nunca el java del PATH), cmdline-tools 23.0,
  platform-tools 37.0.3, build-tools 37.0.0. SHA256 en `reviews/minimax-flutter-apk.md`.
- **Trampas verificadas**: template firma release con **debug key** → patchear
  signingConfig + post-condición "cert SHA-256 ≠ debug digest"; API 34+ W^X →
  dex read-only **al escribir**; `msfvenom -f raw` Android produce **JAR** →
  extraer `classes.dex` para DexClassLoader; 16 KB page sizes (3.50.1 cumple;
  cualquier `.so` propio debe alinear 0x4000); emitir solo arm64-v8a.
- Post-condiciones APK: PK magic + `apksigner verify` v2+v3 + zipalign `-P 16` +
  `aapt2 dump badging` (sdk 36/24) + JAR embebido con SHA256 coincidente.
- Build: `flutter build apk --release` → apksigner sign (`--ks-pass env:`) → verify.

### 4b. Escritorio — `build cpp` (mingw/MSVC) + Flutter desktop opcional

- **Decisión de alcance (directriz del usuario)**: Flutter disponible en todos
  los targets. **Pero** MiniMax y GLM documentan que Flutter desktop NO
  cross-compila (literales upstream) y que unificar bajo Flutter mata la ruta
  cross mingw desde macOS/Linux → **ambas rutas coexisten**:
  - `thetustrat build --target windows-exe --via flutter` (solo host Windows, MSVC;
    bug VS2026 flutter#180481 → forzar generator VS 17 2022).
  - `thetustrat build cpp --target windows-x64-gnu|x86-gnu|windows-x64-msvc`
    (cross desde macOS/Linux con mingw; nativo MSVC vía vswhere + vcvars64).
- Artefacto desktop Flutter = **bundle completo** (exe + DLLs + data/), no el
  exe suelto. Post-condiciones por bundle (reviews/minimax §4).
- C++ (codex): flags reproducibles `-Os -s --gc-sections -static-libgcc
  -static-libstdc++ --no-insert-timestamp -ffile-prefix-map`, `SOURCE_DATE_EPOCH`;
  verificación PE: MZ → PE\0\0 en 0x3c, Machine/Magic 0x8664/0x20b (x64) y
  0x014c/0x10b (x86), imports con llvm-readobj/objdump. CI cross-build real.

### 4c. Encoder MMX — ✅ implementado (Fase 3, integración con cpp)

- `src/mmx.rs`: XOR por qwords, clave determinista anti-badchars, contrato de
  formato documentado. **8 tests + clippy -D warnings en verde.**
- `templates/mmx_decoder.cpp`: x86-only; VirtualAlloc RWX → movq/pxor → EMMS →
  salto. Uso: `thetustrat build cpp --target windows-x86-gnu --encoder mmx`.
  x64+mmx = error claro. Roundtrip real solo en VM de laboratorio.
- Sin promesas de evasión.

### 4d. Encoder chainxor — ✅ implementado (mejora sobre mmx)

- `src/chainxor.rs`: XOR encadenado CBC-like (difusión: 1 byte de entrada cambia
  todos los bloques siguientes), PRNG xorshift64* sembrado (polimorfismo
  determinista), búsqueda de semilla libre de badchars en salida y metadatos,
  contrato de decoder documentado para stub de Fase 3. **12 tests verdes.**
- Estudio comparativo de 6 encoders x86 en `reviews/encoders-estudio.md`.

## 5. MCP (feature-gated; rmcp verificado context7 + Ref + GLM)

Patrón: `#[tool_router]` + `#[tool]` + `#[tool_handler] impl ServerHandler` +
`.serve(stdio()).await`. `Parameters<P>` exige Deserialize + JsonSchema;
handlers Send; subcomando `mcp` cortocircuita antes de cualquier banner.

| Tool | Params | Respuesta |
|---|---|---|
| `doctor` | `{ check?: [tool] }` — sin fix | por tool: versión, ruta, sha_ok, version_ok |
| `list_payloads` | — | matriz generada desde spec.rs (una fuente) |
| `generate_payload` | PayloadSpec + `out` (nombre, no ruta) | artefacto estructurado + sha256 |
| `backdoor_apk` | apk (nombre), spec, `via` enum | artefacto + apksigner verify |
| `create_listener` | lhost/lport/handler, name | ruta del .rc (nunca spawnea msfconsole) |

`lhost`: `#[serde(untagged)] enum { Ip(IpAddr), Host(String) }` + validación
runtime (schemars guía, el código es el gate). Descripciones de tools = doc del
agente: dedicarles tiempo. Riesgos: stdio contaminado (regla "no print"), Send
+ spawn_blocking, semáforo de builds.

## 6. Fases (con adiciones propias y recorte de alcance)

- **Fase 0 ✅** Diagnóstico + inventario + reviews multi-agente.
- **Fase 1** 🔄 scaffold + exec/verify + spec + msfvenom (rutas P1) + doctor +
  config + **manifiesto de procedencia por run** (`runs/<id>/manifest.json`:
  params, versiones de tools, sha256, timestamp — chain-of-custody para el
  informe y verificación de idempotencia).
  Gate: golden argv + stubs + clippy limpio.
- **Fase 2** apk (Flutter primaria, apktool secundaria) + listen (.rc) + pump
  CLI + `doctor --fix` + **`thetustrat verify <file>`** (identifica artefactos:
  tipo, hash, imports PE, firmante APK/debug-key; reusa verify.rs) +
  **`lab/`** (Dockerfile + compose con Metasploit pineado; target E2E
  `--ignored` — convierte "lab-only" en gate real).
- **Fase 3** build cpp (mingw/MSVC, flags codex) + MMX/chainxor integrados al
  pipeline (stub chainxor aquí) + roundtrips en VM lab.
- **Fase 4** MCP + prueba real desde opencode + **skill opencode
  `skills/thetustrat/SKILL.md`** (cuándo/cuándo no llamar cada tool).
- **Fase 5 (opcional)** sandbox del toolchain con bwrap (Linux), adapters
  Sliver/Donut (aquí nace el trait si hace falta).

**Recortes de alcance explícitos** (menos piezas, todas verificadas):
Flutter desktop → fuera por defecto (build cpp cross lo cubre); Trodebi/.deb →
drop; passthrough searchsploit → drop.

Validación de artefactos y roundtrips solo en laboratorio autorizado; nunca
ejecutar payloads contra sistemas reales desde el tooling de desarrollo.

## 7. Fuentes

`reviews/`: agy-seguridad.md · glm-arquitectura-mcp.md · codex-cpp.md ·
grok-msfvenom-cli.md · minimax-flutter-apk.md (pins SHA256 completos ahí).
`advisor/`: Fable NO consultado. Intento 1: salvaguardas cyber bloquearon la duda
MMX. Intento 2 (sanitizado): la herramienta advisor no está disponible en sesión
no-interactiva — requiere habilitar `/advisor fable` una vez en una sesión
interactiva de claude. Pendiente de reintento cuando se habilite; el diseño
queda validado por las 5 reviews, no por el advisor.
mimo CLI: no disponible (API key expirada) — su sección la cubrió grok.
