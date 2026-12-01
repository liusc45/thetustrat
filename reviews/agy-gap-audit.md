Audit de huecos de `/Users/fer/Desktop/secu/thetustrat` (v0.1.0), ordenado por impacto:

### 1) Qué falta para que v0.1.0 sea usable por un operador
- **Carriers inertes (no ejecutan nada)**:
  - `templates/flutter_carrier/android/app/src/main/kotlin/carrier/MainActivity.kt:5-12` está vacío (`TODO(fase 2b)`); `lib/main.dart:38-40` reporta `"loader not implemented"` y jamás carga `classes.dex`. Además `src/flutter.rs:151-156` ignora `--out` (siempre escribe `app-arm64-v8a-release.apk-signed.apk`).
  - `templates/cpp/carrier.cpp:23-28` (`build` con `windows-x64-gnu`, `windows-x64-msvc` o `--encoder chainxor`) solo ancla el buffer y hace `return 0;` (`TODO(laboratorio)`). Solo `--encoder mmx` (`templates/cpp/mmx_decoder.cpp:17-46`, x86) decodifica; `src/chainxor.rs:3` promete un stub de Fase 3 inexistente.
- **Soporte Windows roto en compilación**: `README.md:34` promete Windows, pero `src/cpp/msvc.rs:65,80` no compila en Windows (`src` se sombrea a `&OsStr` en L65 y llama `.parent()` en L80), y `src/tools.rs:3,8`, `src/exec.rs:6`, `src/flutter.rs:2`, `src/doctor.rs:4` usan APIs Unix sin `#[cfg(unix)]`.
- **Rutas y comandos incompletos respecto a README/PLAN**:
  - `src/apk.rs:86-88`: `Via::Apktool` devuelve error `"not wired yet"`.
  - `tools.toml:4-94`: ningún tool define `download` con SHA-256 (`README.md:59`), y `src/doctor.rs:275-282` rechaza `.zip`.
  - `lab/` y `tests/`: **cero** tests `#[ignore]` en el repo (vs `README.md:191`, `CHANGELOG.md:30`); falta `skills/thetustrat/SKILL.md` (`README.md:227`).
  - `src/commands.rs:85-86`: `post` exige `script` posicional, rompiendo `thetustrat post --json` prometido en el doc-comment; `listen --autorun` fija `rhosts: None` (`src/commands.rs:285`), fallando con `privesc-windows`.
  - `src/cli.rs:118-137` (`verify`) no valida firmante APK ni imports PE (`PLAN.md:162`); falta `runs/<id>/failures/` (`PLAN.md:52`), `build`/`post` en `src/mcp.rs:153` y `/v1/build` en `src/http.rs:99-107`.

### 2) Huecos de calidad
- **Archivos >400 líneas** (regla `≤ 400` de `README.md:177`): `src/post.rs` (497), `src/commands.rs` (475), `tests/cpp.rs` (464), `src/apk.rs` (416), `src/flutter.rs` (401).
- **Tests faltantes en módulos críticos**: `src/http.rs` sin tests para `serve()` (L50), `/v1/apk` (L304), `/mcp` ni `allowed_hosts`; `src/mcp.rs` sin test de `backdoor_apk` (L274) ni E2E stdio con binario real (`PLAN.md:77`); `src/doctor.rs` sin tests de `fix()`/`fetch()` (L108, L242); `src/cpp/msvc.rs` sin tests; `src/commands.rs` sin tests CLI de `build`, `apk`, `post` ni `listen --autorun`.
- **Manejo de errores / comportamiento**: `src/commands.rs:377` (`pump --dry-run`) lee todo el archivo con `fs::read` sin respetar `--max`; `src/commands.rs:393` pierde el tipo `PumpError` bajo `FatratError::Tool`; `src/commands.rs:318,354` invocan `msfconsole --version` incluso sin `--launch` (falla/ralentiza si falta `msfconsole`); `expect()` en `src/listener.rs:139` y `src/post.rs:376`.
- **Código muerto**: `Config::workspace` (`src/config.rs:15`), `flutter::doctor` (`src/flutter.rs:230`), `post::exists` (`src/post.rs:394`), y `listener::MCP_SAFE` (`src/listener.rs:17`) / `post::list` (`src/post.rs:328`) usados solo en tests.

### 3) Huecos de seguridad del propio software
- **Rutas de salida y symlinks**: `README.md:185` declara `canonicalize + O_NOFOLLOW`, pero `O_NOFOLLOW` no existe en `src/`. `publish` (`src/msfvenom.rs:102`, `src/cpp.rs:292`, `src/flutter.rs:382`) y `pump::pump` (`src/pump.rs:48`) siguen symlinks; `pump` no restringe `out` con `check_out_name` (`src/commands.rs:360`); `--output-dir` (`src/commands.rs:196`) y `THETUSTRAT_OUTPUT_DIR` (`src/mcp.rs:47`) no confinan ni exigen ruta absoluta.
- **Trust boundaries en HTTP**: `allowed_hosts` solo protege `/mcp` (`src/http.rs:93`), dejando `/v1/*` vulnerable a DNS rebinding/CSRF en loopback (`README.md:217`); el semáforo de 2 builds (`src/mcp.rs:24`) falta en `src/http.rs:198,304` (DoS); la comparación de `THETUSTRAT_HTTP_TOKEN` (`src/http.rs:124`) no es en tiempo constante.
- **Secretos y toolchain**: `src/flutter.rs:182-193` y `314-316` escriben contraseñas en claro en `android/key.properties` y `wrappers/*.sh` (sin `zeroize` ni borrado ante panic); `KeystoreRef::validate` (`src/apk.rs:33`) no bloquea `\n\r\0` en `keystore.path` (inyección en `.properties`); `http.rs:259` y `mcp.rs:87` aceptan cualquier `store_pass_env` remoto (oráculo/lectura de env vars); `src/tools.rs:103-132` no verifica permisos de directorios padre ni `src/doctor.rs:242` fuerza HTTPS.

### 4) Huecos de repo público
- Faltan `LICENSE` (README solo cita GPL-3.0 legacy en L7/L233), `SECURITY.md`, `CONTRIBUTING.md` y CI (`.github/workflows/`).
- `Cargo.toml:1-5` carece de `description`, `license`, `repository`, `readme`, `rust-version`.
- `.gitignore:1-8` no excluye `*.jks`, `*.keystore`, `*.p12`, `.env`, `config.toml`, `*.out`, ni `advisor/answer.md`; además `advisor/`, `reviews/` y `.mimocode/` quedan expuestos en la raíz.
- `README.md:52` dice `98 tests` mientras `README.md:4,226` dicen `106`.

### 5) Los 3 riesgos mayores en un engagement real mañana
1. **Entregables inertes con sello de verificado**: `apk` (`MainActivity.kt:5`) y `build` sin `mmx` (`carrier.cpp:23`) pasan verificación y emiten `manifest.json` verde, pero no ejecutan nada en el objetivo.
2. **Abuso del servidor HTTP local (`/v1/*`)**: sin filtro `Host` ni semáforo en `/v1/*` (`src/http.rs:93,99-109`), una web maliciosa en el host del operador puede lanzar builds pesados o consultar `store_pass_env` arbitrarias en loopback.
3. **Exposición de secretos y bloqueo multiplataforma**: credenciales escritas en claro en `key.properties` y `wrappers/*.sh` (`src/flutter.rs:182,315`) si el proceso aborta, y compilación/ejecución imposible en operadores Windows (`src/cpp/msvc.rs:80`).
