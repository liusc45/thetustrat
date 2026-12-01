Apliqué los cambios de seguridad. `/health`, `/v1/*` y `/mcp` comparten la lista de hosts y rechazan con `421` antes de autenticar. El bearer se compara con XOR acumulado. `/v1/payload` y `/v1/apk` comparten dos permisos y devuelven `503 {"code":"busy"}` al agotarse.

La firma valida ruta y alias, crea los archivos con secretos en modo `0600` y los elimina tanto en éxito como en error. `doctor` exige HTTPS y un SHA-256 válido antes de descargar. Las pruebas usan stubs.

| Gate local | Resultado |
|---|---|
| `cargo fmt` y `cargo fmt --check` | Pasaron |
| Clippy con `-D warnings`, con y sin `http` | Pasó |
| `cargo test` | 104 pasaron; 1 falló |
| `cargo test --features http` | 114 pasaron; 1 falló |

El único fallo en ambas suites fue `timeout_kills_the_whole_process_group`. El sandbox impide que `pgrep` consulte los procesos. En GitHub Actions, un bloqueo de facturación impidió iniciar el job. [Ejecución de CI](https://github.com/liusc45/thetustrat/actions/runs/46718868456)

**Archivos:** `src/{http,apk,flutter,tools,doctor}.rs`, `tests/{http,security}.rs`, `Cargo.toml`, `.gitignore`, `LICENSE`, `SECURITY.md` y `.github/workflows/ci.yml`.

Otro proceso incluyó estos cambios en `a216632` de `main`. Yo no ejecuté `commit` ni `push`. `advisor/answer.md` ya estaba rastreado y sigue en el repositorio pese a la nueva regla de `.gitignore`.
