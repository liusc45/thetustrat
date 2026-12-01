Revisión de seguridad de [PLAN.md](file:///Users/fer/Desktop/secu/thethetustrat/PLAN.md) enfocada exclusivamente en hardening del software.

### 1. Trust boundaries (`MCP/CLI -> spec -> argv -> procesos externos`)
- **MCP/CLI → `spec.rs` (`PayloadSpec`)**: Asumir entrada hostil (en MCP puede venir de prompt injection indirecta). Validar `hostname` con RFC 1123 estricto (solo ASCII `[a-zA-Z0-9.-]`, sin espacios ni control chars), `u16` en `1..=65535`, y `enums` cerrados (allowlist) para targets/formatos/arquitecturas; nunca strings libres ni `extra_args`.
- **`spec.rs` → `templates/` (`minijinja`) y `argv`**: Aunque no haya `sh -c`, existe riesgo de **argument injection** (valores con prefijo `-`) y **template/directive injection** en `.rc` (`listener.rs`) o `.cpp` (un `\n` en un parámetro de `.rc` inyecta comandos `msfconsole` como `!cmd` o `irb`). Rechazar `\r`, `\n`, `\0` y prefijo `-` en todo campo no-flag; aplicar escapado contextual en `minijinja` y usar `--` donde el binario lo soporte.
- **`argv` → Procesos externos (`Command`)**: Los subprocesos (`flutter`, `gradle`, `msfconsole`, `apktool`) leen archivos de `cwd` y entorno. Ejecutar siempre con `env_clear()`, variables mínimas explícitas y `current_dir` fijado al `tempdir` aislado del run (nunca el workspace de origen).

### 2. Toolchain (`doctor.rs`, SHA256 y PATH hijacking)
- **Integridad de `tools.toml` y descargas**: Un `tools.toml` editable en disco anula la verificación SHA256. Embeber el manifiesto en el binario con `include_str!` (o verificar firma GPG/minisign/Sigstore antes de parsearlo). En descargas HTTPS estrictas, verificar firma del proveedor además del SHA256 y extraer archivos protegiendo contra **Zip Slip** (rechazar `..`, rutas absolutas y symlinks en `.zip`/`.tar`).
- **Riesgo de PATH hijacking**: Resolver `apktool`, `apksigner`, `flutter`, `mingw` o `msfvenom` vía `PATH` permite secuestro por binarios en `.` o directorios previos del usuario; además `flutter`/`gradle`/`vswhere` lanzan subherramientas (`java`, `git`, `adb`).
- **Resolución pineada**: Resolver y `canonicalize()` cada binario a su ruta absoluta dentro de `~/.local/share/thetustrat/<tool>/<ver>/...` (o rutas de sistema allowlisted verificadas), comprobar ownership y que no sea writable por group/other (`mode & 0o022 == 0`), e inyectar en `Command` un `PATH` sintético compuesto únicamente por los `bin/` pineados.

### 3. Guardarraíles MCP (`mcp.rs`)
- **Confinamiento de rutas**: `Path::starts_with` léxico no detiene `..` ni symlinks. Usar `cap-std` (`Dir::open_ambient_dir`) o canonicalizar el directorio base de salida, aceptar solo `file_name()` sin separadores y abrir/mover con `O_NOFOLLOW` (sin seguir symlinks en `output/` ni en archivos de entrada).
- **No ejecución de artefactos ni procesos interactivos**: En modo MCP, `create_listener` debe **solo generar el `.rc`**, nunca invocar `msfconsole -r` (riesgo de escape a shell vía `!`). Deshabilitar también `doctor --fix` desde MCP o exigirlo solo por CLI local para evitar descargas/escrituras en toolchain iniciadas por un agente.
- **Logging sin secretos**: La regla de error estructurado ("comando exacto + tail de stderr") y el log de tool calls no deben volcar secretos ni rutas privadas del sistema. Envolver credenciales en `SecretString` (`secrecy` + `zeroize`) con `Debug`/`Display` redactado (`[REDACTED]`) y sanitizar `argv`/`stderr` antes de serializar respuestas MCP.
- **Rate limiting / DoS local**: `flutter build` o `pump.rs` pueden agotar CPU/disco si un agente entra en bucle. Imponer semáforo de concurrencia (máx. 1-2 jobs pesados), timeout con kill de process group (`setsid`/`pgid`) y tope duro de tamaño en `pump.rs` (p. ej. 256 MiB) verificando espacio libre.

### 4. Keystores y credenciales de firma APK
- Nunca guardar keystores, contraseñas ni `key.properties` dentro del repo, `tools.toml` o templates; almacenarlos fuera del proyecto (`~/.config/thetustrat/keystores/` con `0700`/`0600`) o generar keystores efímeros por run dentro del `tempdir` con `0600`.
- **Nunca pasar `--ks-pass pass:...` por `argv`**: queda expuesto en `/proc/<pid>/cmdline`, en el log de ejecuciones externas y en el "comando exacto" de los errores estructurados.
- Pasar contraseñas a `apksigner` mediante `--ks-pass file:<ruta_0600_en_tempdir>` (eliminada tras firmar) o descriptor de archivo (`fd:N`) / variable de entorno aislada en el hijo, manteniendo el valor en memoria con `Zeroizing<String>`.

### 5. Los 5 agujeros más probables y su fix concreto
1. **Fuga de secretos de firma en `argv` y logs de error** (`apksigner` + "comando exacto" en stderr estructurado): *Fix*: usar `--ks-pass file:`/`fd:` con archivo `0600` temporal y redactor obligatorio sobre `argv` antes de loggear o construir errores.
2. **Inyección en `.rc` / `.cpp` vía `minijinja` + ejecución de `msfconsole -r` desde MCP**: *Fix*: validar ausencia de `\r\n\0` y metacaracteres en `PayloadSpec`, escapar por contexto en templates y restringir `create_listener` en MCP a emitir solo el archivo `.rc`.
3. **Escape de confinamiento por symlinks/TOCTOU en `output/` y disk exhaustion en `pump.rs`**: *Fix*: usar `cap-std` / `O_NOFOLLOW` + nombre de archivo simple para el rename atómico, y límite máximo estricto de bytes en `pump.rs`.
4. **Hijacking de toolchain/subprocesos y Zip Slip en `doctor --fix` / `flutter` / `vswhere`**: *Fix*: `tools.toml` embebido con `include_str!`, validación de rutas al descomprimir, verificación de permisos + ruta absoluta pineada, `env_clear()` y `cwd` en `tempdir`.
5. **Argument injection en adapters pese a no usar `sh -c`** (`msfvenom`, `apktool`, `mingw`): *Fix*: rechazar todo valor de usuario que empiece por `-`, usar enums cerrados para flags/opciones y delimitar posicionales con `--` cuando aplique.
