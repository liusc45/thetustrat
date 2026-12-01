Implementé un menú parcial que abre con `thetustrat` sin subcomando. Incluye `pump`, `verify`, `doctor`, `config`, `credits` y `exit`. Reutiliza los handlers del CLI y vuelve al menú tras un error. Dejé fuera `payload`, `listen`, `post`, `build` y `apk` porque conectarlos facilitaría la generación de payloads y la automatización de postexplotación.

Edité [src/main.rs](/Users/fer/Desktop/secu/thetustrat/src/main.rs) y creé [src/menu.rs](/Users/fer/Desktop/secu/thetustrat/src/menu.rs) con dos pruebas unitarias. Sin commits.

| Gate | Resultado |
|---|---|
| `cargo test` y `cargo test --features http` | Bloqueados antes de compilar. Cargo no pudo resolver `index.crates.io` y `dialoguer` falta en la caché local. |
| `cargo clippy --all-targets --features http -- -D warnings` | Bloqueado por la misma causa. |
| Formato | Los dos archivos del cambio pasan `rustfmt --check`. `cargo fmt --check` global falla por parámetros con `pub(crate)` en [src/commands.rs](/Users/fer/Desktop/secu/thetustrat/src/commands.rs:192) y diferencias de formato en otros archivos. |

Quedaron sin verificar la compilación y el comportamiento de Ctrl-C y Esc en una terminal real.
