# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.1.0/).
El versionado semántico aún no aplica: el proyecto está en `0.x` y la interfaz puede cambiar sin aviso.

## [0.1.0] - 2026-12-01

Primera publicación pública. Reescritura en Rust de la idea de
[TheFatRat](https://github.com/Screetsec/TheFatRat) (bash, 1.9.8, 2022): no es un port 1:1.

### Añadido

- **Core**: `exec` (runner único con kill de grupo, timeout, `env_clear`, PATH sintético),
  `verify` (post-condiciones por magic bytes y SHA-256), `tools` (`tools.toml` embebido,
  versión mínima, permisos), `config`, `spec` (11 rutas cerradas msfvenom), errores con
  `code` estable y stderr truncado/redactado.
- **CLI** `thetustrat`: `payload`, `listen` (con `--launch` y `--autorun`), `post`, `pump`,
  `verify`, `build`, `apk`, `doctor` (`--fix`), `config`; `--dry-run` y `--json` en todo.
- **Post-explotación** (`post`): 13 scripts `.rc` con módulos verificados contra
  `rapid7/metasploit-framework` master a 2026-12-01 — recon, network, privesc (multi/Linux/Windows),
  migrate, credentials, hashdump, linux-recon y persistencia Windows (telemetry, BITS, PowerShell profile).
- **Encoders propios**: `mmx` (XOR por qwords) y `chainxor` (XOR encadenado con difusión, semilla, badchars).
- **`build cpp`**: templates C++ con flags reproducibles, cross mingw (x64/x86) o MSVC vía `vswhere`,
  verificación PE sin ejecutar.
- **`apk`**: carrier Flutter 3.50.1 con pins verificados, firma con keystore propia, certificado ≠ debug key.
- **Manifiesto de procedencia** por run (`runs/<id>/manifest.json`): params, versiones, SHA-256, timestamp.
- **MCP** (feature `mcp`, stdio): `doctor`, `list_payloads`, `generate_payload`, `create_listener`, `backdoor_apk`.
- **API HTTP con axum** (feature `http`): MCP Streamable HTTP en `/mcp` y JSON en `/v1`;
  loopback salvo `THETUSTRAT_HTTP_TOKEN`, `Host` allowlist, semáforo de builds.
- **Laboratorio como código**: `lab/` con Dockerfile Kali + Metasploit pineado y E2E `--ignored`.
- 106 tests (sin red ni msfvenom real), `clippy -D warnings` limpio, `#![forbid(unsafe_code)]`.

### Corregido respecto al legacy

- `migrate -n wininit.exe` (sintaxis vieja) → `post/windows/manage/priv_migrate`.
- Rutas de módulos inexistentes (`killfw`, `credential_collector`, `env_env`, `hashdump` multi, `enum_patches`).
- `screenshot` con `-v` duplicado; `pidgin_cred` eliminado (aplicación descatalogada).
- Éxito sin verificar: ahora un artefacto de 0 bytes es `verification_failed`, no "Done!".

### Eliminado a propósito

- Microsploit (macros Office), backdoor-factory, APKs precompilados, cadenas "FUD" de encoders, Trodebi/.deb.

[0.1.0]: https://github.com/liusc45/thetustrat/releases/tag/v0.1.0
