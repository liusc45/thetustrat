# agy — revisión de seguridad del trabajo derivado de Mirai (2026-12-01)

Modo: solo lectura (`--mode plan --sandbox`), sobre el árbol en el commit `5f0f05f`.
Alcance: `src/audit.rs`, `src/iocs.rs` + `assets/`, `src/chainxor.rs` +
`templates/cpp/chainxor_decoder.cpp`, `GET /v1/iocs`, herramienta MCP `iocs`.

## Hallazgos y resolución

| # | Severidad | Hallazgo | Resolución |
|---|---|---|---|
| 1 | **Alta** | `Scope::allow_ip` devuelve `Ok` cuando `allowed_cidrs` está vacío: un `scope.toml` sin CIDRs (o solo con dominios/fecha) dejaba que `audit` escaneara cualquier IPv4. | `audit::scan` exige `!allowed_cidrs.is_empty()`; sin CIDRs es un error de `/scope`. Test: `a_scope_without_cidrs_refuses_to_run`. |
| 2 | Media | `expand_cidr` con `/0` desplazaba 32 bits (pánico / resultado erróneo) y `255.255.255.255/32` desbordaba el contador (envuelve a `0.0.0.0`). | `/0` se rechaza; el rango se recorre con `(first..=last).take(max)`, sin incrementar a mano; `start + (size - 1)` evita el desbordamiento por orden de evaluación. Test: `a_whole_internet_range_and_the_last_address_are_handled`. |
| 3 | Media (corrección) | `scan` esperaba cada `probe` antes de liberar el permiso: la concurrencia real era 1. | Cada sonda corre en su propia tarea (`JoinSet`) y retiene el permiso; el resultado se ordena. Test: `probes_really_run_concurrently` (tres listeners que solo responden cuando los tres fueron contactados). |
| 4 | Baja | Sin techo en `--rate`, `--max-hosts` ni `--max-connections` (una tasa altísima colapsaba el intervalo a cero). | Techos duros: 128 conexiones, 160 pps (los del escáner original) y 4096 hosts; fuera de rango es un error de spec. Test: `the_caps_cannot_exceed_the_original_scanner`. |
| 5 | Baja | `check_not_expired` comparaba solo 10 bytes como texto: un `expires_at` con formato raro eludía la expiración. | Falla cerrado salvo `YYYY-MM-DD` válido (con mes 1..=12 y día 1..=31). Test: `a_malformed_or_past_expiry_fails_closed`. |
| 6 | Menor | El tool MCP `iocs` prometía YARA/credenciales en su descripción pero no aceptaba `format`. | Añadido el parámetro `format` (`json`/`yara`/`credentials`); cualquier otro valor es un error de `/format`. |
| 7 | Menor | `chainxor::decode` aceptaba `real_len == 0` aunque los encoders lo rechazan. | `decode` rechaza el payload vacío con `InvalidLength`. |

## Lo que agy revisó y encontró correcto

- El decoder C++ y el encoder Rust coinciden y mantienen W^X (RW → RX).
- `audit` no está expuesto en HTTP ni MCP (a propósito: es la única orden que toca la red).
- `/v1/iocs` y el tool `iocs` devuelven datos estáticos; ningún secreto ni ruta se filtra.
- `default-credentials.txt` se embebe en el binario: es dato público (hechos, no código) y solo
  accesible desde la CLI y MCP, nunca se envía a ningún destino.
