# Architecture Snapshot

## Repository Map

| Module | Language | Symbols | Exported |
|--------|----------|---------|----------|
| `src` | rust | 351 | 189 |
| `src/cpp` | rust | 8 | 8 |
| `src/spec` | rust | 1 | 0 |
| `templates/cpp` | cpp | 6 | 6 |
| `templates/flutter_carrier/android/app/src/main/kotlin/carrier` | kotlin | 1 | 1 |
| `templates/flutter_carrier/lib` | dart | 5 | 5 |
| `tests` | rust | 43 | 0 |
| `tests/common` | rust | 12 | 12 |

## Extraction Quality

- Files parsed: **54** / 85 seen (0 file(s) + 2 directory tree(s) skipped by ignore globs)
- Parse errors: 0

## Architecture Pattern

_No specific architecture pattern detected._

## Entry Points

- **handler**: `src.serve` (src/http.rs)
- **handler**: `src.serve` (src/mcp.rs)
- **main**: `src.main` (src/main.rs)
- **main**: `templates/cpp.main` (templates/cpp/carrier.cpp)
- **main**: `templates/flutter_carrier/lib.main` (templates/flutter_carrier/lib/main.dart)
- **route** GET `/health` (src/http.rs)
- **route** GET `/v1/doctor` (src/http.rs)
- **route** GET `/v1/payloads` (src/http.rs)
- **route** POST `/v1/apk` (src/http.rs)
- **route** POST `/v1/listener` (src/http.rs)
- **route** POST `/v1/payload` (src/http.rs)
- **route** POST `/v1/post` (src/http.rs)

## Routes

| Method | Path | File | Type |
|--------|------|------|------|
| GET | `/health` | `src/http.rs` |  |
| POST | `/v1/apk` | `src/http.rs` |  |
| GET | `/v1/doctor` | `src/http.rs` |  |
| POST | `/v1/listener` | `src/http.rs` |  |
| POST | `/v1/payload` | `src/http.rs` |  |
| GET | `/v1/payloads` | `src/http.rs` |  |
| POST | `/v1/post` | `src/http.rs` |  |

## Dependency Rules

- `src/cpp` -> `src`
- `src/spec` -> `src`
- `src` -> `src/cpp`
- `src` -> `src/spec`
- `src` -> `src`
- `tests` -> `src/cpp`
- `tests` -> `src/spec`
- `tests` -> `src`
- `tests` -> `tests/common`

## Critical Modules

| Module | Fan-In | Fan-Out | Criticality |
|--------|--------|---------|-------------|
| `src` | 199 | 189 | high |
| `tests` | 0 | 52 | high |
| `src/spec` | 22 | 1 | high |
| `tests/common` | 17 | 0 | high |
| `src/cpp` | 9 | 5 | high |

## Risk Zones

- **Cyclic dependency detected (2 modules)** (confidence: 100%): The following modules form a dependency cycle: src -> src/cpp -> src. All of them compile into "thetustrat", so this is NOT a build-order problem — mutual references between namespaces or submodules inside one assembly/crate are legal and ordinary, and the build system forbids cycles between units anyway. Read it as a coupling signal: the cycle means these directories cannot be understood, moved or split apart independently.

---

*Generated at 2026-12-01T18:44:18Z in 482.4425ms. 1081 facts, 50 insights.*
