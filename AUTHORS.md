# Authors and contributors

## Original idea — TheFatRat

- **Edo Maland ~ [@screetsec](https://github.com/screetsec)** — author of
  **[TheFatRat](https://github.com/Screetsec/TheFatRat)** (GPL-3.0), the bash tool whose flows
  inspired this project: msfvenom payload generation, listeners, APK backdooring, Windows
  carriers and post-exploitation scripts. None of its code is copied; the idea and the UX are
  credited here. Thank you for the original work.

## Multi-agent design and implementation

This project was planned and built with an orchestrated multi-agent workflow (2026-12-01).
Their reviews live in `reviews/`:

| Agent | Contribution |
|---|---|
| **agy** (security review) | Trust boundaries, argument/template injection, PATH pinning, keystore handling, gap audit (`reviews/agy-*.md`) |
| **MiniMax M3.1-Flash** | Flutter carrier feasibility and verified upstream pins (Gradle 9.5.0, AGP 9.3.1, SDK 36, JDK 17) |
| **GLM-5.3** | Architecture: `exec`/`verify` ownership, error hierarchy, MCP tool surface, test strategy |
| **codex** | C++ Windows toolchain: mingw flags, `vswhere`/`vcvars64`, PE verification, CI cross-build |
| **grok** | msfvenom adapter, listener and CLI design |
| **Kimi (k2.7-code, Ollama Cloud)** | `chainxor` encoder and the encoder study (`reviews/encoders-estudio.md`) |
| **OpenCode + Kimi** | Orchestration, implementation, integration and verification |

Tooling research used context7, Ref and public web sources (Rapid7 weekly wrap-ups, the
Metasploit tree). Metasploit is a Rapid7 project; Flutter is a Google project.

## Maintainer

- **fer** ([@liusc45](https://github.com/liusc45)) — direction, integration and review.
