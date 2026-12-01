# Revisión arquitectura + MCP — thetustrat (GLM)

Basado en `PLAN.md`. Supone lo ya decidido (un crate, rmcp feature-gated, Command por array). No repite el hardening de `agy-seguridad.md`; lo complementa.

## 1. Módulos

**Falta lo más importante: nadie es dueño de la ejecución.** Post-condiciones, timeout con kill de grupo, env_clear, tempdir→output con rename atómico y captura de stderr son transversales a msfvenom/apk/cpp/flutter. Si viven inline en cada adapter se duplican 4× y cada duplicación es un bug de robustez. Propuesta:

- `exec.rs`: runner único (tokio::process::Command, `process_group(0)`, timeout→kill del grupo, stdout/stderr piped, PATH sintético). Adapters solo construyen argv.
- `verify.rs`: post-condiciones (magic bytes, tamaño, `apksigner verify`, imports PE). Separado de exec porque apk lo reutiliza tras rebuild y cpp tras link.
- `config.rs` y `tools.rs` (parseo/pinning de tools.toml) faltan en el árbol del PLAN pese a que Fase 1 y §3b los exigen. Doctor queda solo en checks + orquestación de fix.

**Trait Adapter: no, todavía.** msfvenom es generador (spec→binario); apk es post-procesador de un input del usuario (decode→inyecta→rebuild→sign); cpp es build de template. Firmas que no unifican: inventar `trait Adapter { generate(spec) }` para esto es abstraer sobre lo que no comparten. Lo compartido real (argv, exec, verify) ya queda extraído en los módulos de arriba. Regla de tres: el trait se justifica recién en Fase 5 con Sliver/Donut, cuando exista un *segundo generador*. Hoy basta compartir datos: un `RunContext { tempdir, out_dir, timeout, deps }` que cada módulo recibe. Nota: la declaración de deps por comando (§3b.3) es mejor como `const DEPS: &[Tool]` por módulo que como método de trait — datos, no polimorfismo.

**listener.rs es el único proceso long-running e interactivo** (msfconsole): lifecycle distinto de los runners one-shot. Arquitectura: Fase 2 debe emitir solo el `.rc`; ejecutar msfconsole es subcomando CLI opcional. Si alguna vez corre desde MCP, va a colgar el stdio del agente — decision de arquitectura, no solo de seguridad. `pump.rs`: mantenerlo función pura (sin procesos); copy pesado vía `spawn_blocking`. `mcp.rs`: delegación fina a las mismas funciones que usa el CLI — cero lógica de negocio ahí, o aparecen dos comportamientos distintos entre CLI y agente.

Sobra: nada. El árbol es mínimo y correcto tras añadir exec/verify/tools/config.

## 2. Errores (thiserror)

Un enum raíz `FatratError` con variantes que el agente pueda *ramificar por código estable*:

```rust
Spec { field, value, reason }        // ej: field="lhost", reason=NotRfc1123
MissingTool { tool, need, found, fix } // fix: comando doctor exacto
ToolFailed { tool, argv, exit, stderr_tail, hint }
Timeout { tool, argv, secs }
VerificationFailed { artifact, expected, found } // ej: expected="MZ", found="PK"
Io(std::io::Error) / Template(minijinja::Error)
```

Contexto por variante, pensado para autocorrección MCP:

- **Spec**: field en forma JSON-pointer, valor ofensivo y gramática aceptada. El agente reintenta en un turno.
- **MissingTool**: binario, versión mínima, ruta pineada esperada, y `fix` = string ejecutable (`thetustrat doctor --fix apktool`). Sin fix accionable el agente solo puede fallar.
- **ToolFailed**: argv exacto (redactado — cf. ks-pass en agy-seguridad), exit code distinguiendo señal vs código, y **stderr tail acotado (~40 líneas / 4 KiB)** con marcador de truncado. Un build de flutter vuelca miles de líneas: volcarlo entero al contexto del agente lo envenena.
- **Timeout**: tool, duración y qué es "normal" para ese tool (flutter: minutos; msfvenom: segundos) para que el agente distinga bug de lentitud.
- **VerificationFailed**: ruta, propiedad esperada vs observada. Decisión: retener el artefacto corrupto en `runs/<id>/failures/` (con cap de N) en vez de borrarlo — son los fallos más caros de diagnosticar a ciegas.

Serialización: cada variante → JSON `{ code: "missing_tool", ...campos }` con `code` estable (doc en `list_payloads` o descripción de tool). Los éxitos también estructurados: `{ artifact: { path, bytes, sha256, kind }, argv }` — el sha256 del artefacto permite al agente verificar idempotencia sin re-ejecutar.

## 3. MCP

**Tools (v1):**

| Tool | Params | Respuesta |
|---|---|---|
| `doctor` | `{ check?: [tool...] }` — solo lectura, sin `fix` desde MCP | por tool: versión pineada, ruta, sha_ok, version_ok |
| `list_payloads` | — | matriz platform×format×handler + notas de msfvenom. Generada desde spec.rs (una sola fuente) |
| `generate_payload` | PayloadSpec: `platform`, `arch`, `format`, `handler` (enums), `lhost`, `lport: u16`, `out?` (nombre de archivo, jamás ruta) | artefacto estructurado |
| `backdoor_apk` | `apk` (nombre en workspace), spec (lhost/lport/handler), `via` enum | artefacto + resultado apksigner verify |
| `create_listener` | lhost/lport/handler, `name` | ruta del `.rc`; nunca spawnea msfconsole |

Sin `pump` ni `doctor --fix` en MCP: el agente no los necesita y añaden riesgo de disco/descarga. `lhost` como `#[serde(untagged)] enum Lhost { Ip(IpAddr), Host(String) }` + validación RFC1123 en `validate()` — schemars no expresa bien la gramática de hostname; el schema guía al agente, el código es el gate real. `deny_unknown_fields` en PayloadSpec para rechazar basura. Las descripciones de las tools son la única doc del agente: dedicarles tiempo real.

**Riesgos rmcp concretos:**

1. **stdout contaminado** = riesgo #1 de stdio. No basta "logs a stderr": clap imprime help/errores a stdout, y `--json` del CLI también. Regla de arquitectura: *nada por debajo del límite CLI hace print* — módulos devuelven valores, presentación (pretty/JSON) solo en main.rs. `tracing_subscriber` con writer stderr desde el inicio de main; subcomando `mcp` cortocircuita antes de cualquier banner. Y `Stdio::piped()` en stdout/stderr de todo hijo: el banner de un msfvenom heredando stdout rompe el framing JSON-RPC.
2. **Send bounds**: el router boxea futures `Send`; el estado del server (`Arc<Config>`, engine) debe ser `Send + Sync`. Trampa típica: `std::fs` bloqueante dentro del handler (pump copiando 100 MB) congela el reactor → `spawn_blocking` para fs pesado. `tokio::process::Command` (no std) para poder await + kill asíncrono del grupo.
3. **Runtime compartido**: un solo `#[tokio::main]` multithread sirve CLI y MCP; sin problema mientras no haya estado `'static` mutable. Semáforo (1-2 jobs) para builds pesados: MCP permite requests concurrentes y dos `flutter build` en paralelo matan la máquina.

## 4. Tests

1. **Unit spec→argv** (la capa más valiosa del producto): table-driven, spec → `Vec<String>` golden, incluyendo un caso de rechazo por regla de validación. Pure, sin fs, documentan el contrato msfvenom.
2. **Integración con stubs**: scripts falsos en tempdir prependeado al PATH que el test controla; `HOME` sobreescrito a tempdir (doctor no toca `~/.local` real). Casos: éxito con artefacto válido (stub escribe magic bytes), exit 0 con archivo vacío (→ VerificationFailed), exit≠0 con stderr (→ ToolFailed con tail), sleep (→ Timeout), binario ausente (→ MissingTool), y un stub que spawnea un hijo que sobrevive al padre para verificar el kill de grupo.
3. **MCP en dos niveles**: (a) in-memory — server + cliente sobre canal duplex (`IntoTransport` acepta `(Sink, Stream)`), llamar tools y asertar JSON; corre en `cargo test` sin procesos. (b) E2E — `TokioChildProcess::new(Command::new(env!("CARGO_BIN_EXE_thetustrat")).arg("mcp"))` desde `tests/`: prueba el binario real y la pureza de stdio — cualquier `println!` que contamine stdout rompe el parseo y el test falla solo. El builder captura el stderr del hijo: asertar que los logs van ahí. E2E con msfvenom real: `--ignored`, solo en contenedor de laboratorio.

## 5. Top 3 riesgos

1. **Pipeline apktool-injection es frágil contra APKs modernos** (split APKs, firma v2/v3, resource shrinking) — era el punto más débil del legacy y hoy es peor. Mitigación: `apksigner verify` como gate duro (ya planeado) + promover `--via flutter` a ruta *primaria* en Fase 3 + corpus de 3 APKs reales en CI para definir qué formas se soportan y fallar explícito fuera de ese subset.
2. **Contaminación de stdio / bloqueo del runtime MCP** (println, fs bloqueante, concurrencia). Mitigación: regla "no print bajo el límite CLI" + tracing a stderr + test E2E child-process que falla si algo contamina + spawn_blocking + semáforo. Es el bug que no se ve hasta la primera sesión real con un agente.
3. **msfvenom como oráculo móvil**: argv correcto es el core del producto, pero Metasploit renombra/depreca opciones entre versiones; los golden tests fijan *nuestro* contrato, no el de él. Mitigación: versión de Metasploit pineada en tools.toml para el laboratorio, doctor verificando versión de msfvenom, y smoke test E2E en el contenedor (parsea la ayuda o genera un payload real) que detecta drift antes que el usuario.
