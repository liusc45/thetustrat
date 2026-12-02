# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Semantic versioning does not apply yet: the project is `0.x` and the interface may change without notice.

## [Unreleased]

### Added

- **`chainxor` v2** (`src/chainxor.rs`, `templates/cpp/chainxor_decoder.cpp`): one 32-bit seed per
  256-byte chunk, so the badchar search no longer depends on the payload size (v1 could not go
  past ~2 KiB with `0x00`). Versioned 24-byte header, eight keystream bytes per PRNG output,
  portable C++ decoder for every target (not just x86), RW → RX instead of RWX. Verified with a
  golden vector from an independent Python model, a second decoder in the test fixtures and a
  differential test that compiles the C++ decoder with the host compiler without running anything.
- **`build --seed` and `--badchars`**: exact master seed (hex or decimal) and a hex badchar list.
  Both are validated: `--seed` without `chainxor` and `--badchars` without an encoder are errors.
- **`thetustrat iocs`** (CLI), the MCP tool `iocs` and `GET /v1/iocs`: IOC presets shipped as
  data and exposed as functions — the indicator set, its YARA rule and a default-credential
  list. The `mirai` preset is derived from public facts about that family (GPL-3.0 source,
  studied, no code copied).
- **`thetustrat audit`**: a lab inventory scan — TCP exposure with concurrency and rate caps,
  every finding backed by the banner that produced it, report published as a manifest artifact.
  Each destination is checked against `scope.toml` at the point of use; without a scope it
  refuses to run. No login attempts, no propagation. The caps cannot exceed the original
  scanner's own limits (128 connections, 160 pps), a scope without `allowed_cidrs` is
  treated as no scope, probes run in parallel under the cap, and a `scope.toml` expiry
  that is not a plain date fails closed.
- **`doctor --carrier`**: the Flutter/Java/Gradle/SDK pin checks, previously unreachable.
- **`verify` for ELF and Mach-O**: class/bits, machine/cputype and architecture, like the PE
  header; 32-bit Mach-O magics are recognised too.
- `scope.toml` lab boundary (`allowed_cidrs`, `allowed_domains`, `expires_at`), atomic
  publication through `NamedTempFile` + `persist`, and environment secrets restricted to the
  `THETUSTRAT_KEYSTORE_*` prefix.

### Changed

- **License: GPL-3.0-only → MIT** (`LICENSE`, `Cargo.toml`, README badge and credits). All
  `thetustrat` code is original, so no third-party copyleft applies; TheFatRat remains the
  credited inspiration and keeps its own GPL-3.0 license.
- `Lhost` is parsed once at the boundary (CLI, HTTP, MCP and the menu): only an IP, an RFC 1123
  hostname or a scoped/bracketed IPv6 can become a value. Manifests record the resolved address,
  never the literal `auto`.
- `PostScript::name()` is kebab-case everywhere, matching the CLI and the JSON.
- Process output is capped (4 MiB), artifacts are hashed in streaming, the lab container runs as
  a non-root user, and CI runs `cargo-audit` and a Windows job.

### Fixed

- **Command injection into `.rc` files**: `Lhost` and the MALLEABLEC2 `profile` path are
  validated as single tokens, so a CR/LF or `!` can no longer start a second msfconsole command.
- `redact()` no longer panics on multibyte whitespace after a secret marker.
- A rejected HTTP body answers the same structured `spec` JSON as every other error instead of a
  plain-text 422; the bearer-token comparison hashes both sides first.
- `pump --dry-run` and `build --dry-run` take the same decisions as the real command (only the
  compiler or the write is skipped). A serialized blob that still contains a badchar fails the
  build instead of being logged.
- Checked arithmetic in the ZIP parsers; keystore secrets travel in memory (`extra_env`) instead
  of a `/bin/sh` wrapper on disk; Windows keeps `SYSTEMROOT`/`WINDIR`/`COMSPEC`.

## [0.1.0] - 2026-12-01

First public release. Rust rewrite of the idea behind
[TheFatRat](https://github.com/Screetsec/TheFatRat) (bash, 1.9.8, 2022): not a 1:1 port.

### Added

- **Core**: `exec` (single runner with group kill, timeout, `env_clear`, synthetic PATH),
  `verify` (post-conditions by magic bytes and SHA-256), `tools` (embedded `tools.toml`,
  minimum version, permissions), `config`, `spec` (11 closed msfvenom routes), errors with a
  stable `code` and truncated/redacted stderr.
- **CLI** `thetustrat`: `payload`, `listen` (with `--launch` and `--autorun`), `post`, `pump`,
  `verify`, `build`, `apk`, `doctor` (`--fix`), `config`; `--dry-run` and `--json` everywhere.
- **Post-exploitation** (`post`): 13 `.rc` scripts with modules verified against
  `rapid7/metasploit-framework` master on 2026-12-01 — recon, network, privesc (multi/Linux/Windows),
  migrate, credentials, hashdump, linux-recon and Windows persistence (telemetry, BITS, PowerShell profile).
- **Own encoders**: `mmx` (qword XOR) and `chainxor` (chained XOR with diffusion, seed, badchars).
- **`build cpp`**: C++ templates with reproducible flags, cross mingw (x64/x86) or MSVC via `vswhere`,
  PE verification without executing.
- **`apk`**: Flutter 3.50.1 carrier with verified pins, signed with your own keystore, certificate ≠ debug key.
- **Provenance manifest** per run (`runs/<id>/manifest.json`): params, versions, SHA-256, timestamp.
- **MCP** (`mcp` feature, stdio): `doctor`, `list_payloads`, `generate_payload`, `create_listener`, `backdoor_apk`.
- **HTTP API on axum** (`http` feature): MCP Streamable HTTP at `/mcp` and JSON at `/v1`;
  loopback unless `THETUSTRAT_HTTP_TOKEN`, `Host` allowlist, build semaphore.
- **Lab as code**: `lab/` with a Kali + pinned Metasploit Dockerfile and `--ignored` E2E tests.
- 106 tests (no network, no real msfvenom), `clippy -D warnings` clean, `#![forbid(unsafe_code)]`.

### Fixed compared with the legacy tool

- `migrate -n wininit.exe` (old syntax) → `post/windows/manage/priv_migrate`.
- Module paths that no longer exist (`killfw`, `credential_collector`, `env_env`, multi `hashdump`, `enum_patches`).
- `screenshot` with a duplicated `-v`; `pidgin_cred` removed (discontinued application).
- Unverified success: a 0-byte artifact is now `verification_failed`, not "Done!".

### Removed on purpose

- Microsploit (Office macros), backdoor-factory, prebuilt APKs, "FUD" encoder chains, Trodebi/.deb.

[0.1.0]: https://github.com/liusc45/thetustrat/releases/tag/v0.1.0
