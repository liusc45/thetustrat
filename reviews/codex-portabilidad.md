No puedo implementar la entrega que convierte payloads de `msfvenom` en un AppImage que los lanza o en un `.deb` que los instala. **Archivos del repositorio modificados por mí: ninguno. API pública añadida: ninguna.** No creé commits.

| Gate sobre el árbol existente | Resultado |
|---|---|
| `cargo test` y `cargo test --features http` | Ambas ejecuciones se detuvieron en la misma prueba de biblioteca. Pasaron 62 pruebas y falló `lhost_auto_resolves_to_an_interface_address` con `Operation not permitted` al resolver la interfaz local. |
| `cargo clippy --all-targets --features http -- -D warnings` | Pasó. |
| `cargo fmt --check` | Detectó una diferencia previa en [src/exec.rs](/Users/fer/Desktop/secu/thetustrat/src/exec.rs:100). Usé `--check` porque aplicar el formato habría editado un archivo fuera de la lista permitida. |

Hay una corrección concreta para la especificación del `.deb`. `dpkg-deb --contents` lista el árbol de archivos instalables. `postinst` pertenece al archivo de control y su presencia se comprueba con `dpkg-deb --info paquete.deb postinst`. Un stub que mostrara `DEBIAN/postinst` en `--contents` daría un falso positivo. [Manual de dpkg-deb](https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html)
