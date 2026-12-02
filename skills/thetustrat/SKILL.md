---
name: thetustrat
description: Generate verified payloads, listeners and post-exploitation scripts with thetustrat (Rust orchestrator over msfvenom, Flutter and mingw). Use when the user asks to create a payload, listener, Windows executable or Android carrier for an AUTHORIZED lab engagement, or to check the toolchain with doctor. Not for unauthorized targets, not for evasion.
---

# thetustrat

Orchestrator for authorized lab work. Binary: `thetustrat` (build with `cargo build --release`;
MCP with `--features mcp`, HTTP+axum with `--features http`).

## When to use / when not to

- Use for: generating artifacts in the user's own lab, checking the toolchain, writing handler
  or post-exploitation `.rc` files, inspecting artifacts (`verify`).
- Do NOT use against systems without written authorization, and never claim AV/EDR evasion.
- The tool **never runs what it generates**; do not execute artifacts for the user either.

## Preferred interfaces

1. **MCP** (`thetustrat mcp`, stdio): `doctor`, `iocs`, `list_payloads`, `generate_payload`,
   `create_listener`, `backdoor_apk`.
2. **HTTP** (`thetustrat serve --addr 127.0.0.1:8787`): `/health`, `/v1/payloads`, `/v1/doctor`,
   `/v1/iocs`, `/v1/payload`, `/v1/listener`, `/v1/post`, `/v1/apk`; `/mcp` speaks Streamable HTTP.
3. **CLI** for everything else (including `--launch` of msfconsole, which MCP/HTTP never does, and
   `audit`, the lab inventory scan, which is CLI-only on purpose: it touches the network and
   refuses to run without a `scope.toml` that declares `allowed_cidrs`).

## Rules for agents

- Start with `doctor` (or `/v1/doctor`) and fix what it reports before generating anything.
- Every write supports `--dry-run`; use it first when unsure of a route.
- Errors carry a stable `code`: `spec` (fix the parameter named in `field`), `missing_tool`
  (run the `fix` command), `tool_failed` (read `stderr_tail`), `verification_failed`
  (the artifact is retained under `output/failures/` for inspection), `timeout`
  (compare with `normal` seconds before retrying).
- Intrusive post scripts (`privesc-*`, `persist-*`) require the listener parameters and change
  the target host: confirm with the user before writing them.
- Read `README.md` for the full route/script catalogs and `PLAN.md` for the design.
