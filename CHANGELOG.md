# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Semantic versioning does not apply yet: the project is `0.x` and the interface may change without notice.

## [Unreleased]

### Changed

- **License: GPL-3.0-only → MIT** (`LICENSE`, `Cargo.toml`, README badge and credits). All
  `thetustrat` code is original, so no third-party copyleft applies; TheFatRat remains the
  credited inspiration and keeps its own GPL-3.0 license.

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
