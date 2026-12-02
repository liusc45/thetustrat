# Estudio a fondo del encoder — thetustrat

- Fecha: 2026-12-01 · Repo: <https://github.com/liusc45/thetustrat>
- Autores: opencode (análisis + medición), codex (revisión independiente, solo lectura), mimo (revisión independiente, solo lectura).
- Alcance: laboratorio autorizado. El objetivo del encoder es **ofuscación + evitación de badchars**, no confidencialidad.
- Nota de concurrencia: codex estaba editando `chainxor.rs`/`mmx.rs`/`cpp.rs` durante el análisis; las referencias de línea corresponden al árbol de las 15:40–15:50.

## 0. Resumen ejecutivo

El cuello de botella **no es el algoritmo de cifrado**, son dos cosas estructurales:

1. `chainxor` no tiene decoder: su salida se incrusta en `templates/cpp/carrier.cpp`, que **no decodifica ni ejecuta nada** (TODO de laboratorio). Hoy `build --encoder chainxor` produce un EXE que no hace nada con el payload. Es el hueco funcional nº 1.
2. La búsqueda de una **seed única para todo el payload** tiene probabilidad de éxito `p = ((256-k)/256)^n`: colapsa exponencialmente con la longitud. Por eso existe `CHAINXOR_MAX_LEN = 2048` (`src/cpp.rs:26`). Un meterpreter *stageless* (cientos de KB) es inviable con este diseño, no por presupuesto de cómputo sino por combinatoria.

Propuesta: **formato v2 con seed por chunk** (coste de búsqueda independiente del tamaño), **8 bytes consumidos por salida del PRNG** (hoy 1), contrato bit-exacto con *golden vectors* y un decoder C++ verificado **sin ejecutar el payload** (RW + `memcmp`; la ejecución queda en la VM).

Criterio de "mejor encoder" alineado con la filosofía del repo: éxito garantizado o error tipado y accionable; ausencia de badchars demostrada en **todo** el buffer serializado (cabeceras y tabla de seeds incluidas); reproducibilidad bit-exacta; contrato verificable fuera de Rust. La entropía y la "difusión" son métricas descriptivas, **no** garantías.

## 1. Estado actual

| Pieza | Algoritmo | Salida | Decoder | Límite |
|---|---|---|---|---|
| `src/mmx.rs` | XOR repetitivo de 8 bytes: `data[i] = plain[i] ^ key[i%8]` | datos, sin cabecera, padding `0x90` a múltiplo de 8 | `templates/cpp/mmx_decoder.cpp` (MMX `movq`/`pxor`/`emms`), EXE 32-bit mingw | búsqueda greedy por posición: exacta y barata a cualquier tamaño |
| `src/chainxor.rs` | `c_i = p_i ^ prng_low8_i ^ c_{i-1}`, PRNG = xorshift64\* A1(12,25,27)·M32 | cabecera 24 B (`real_len^seed`, `padded_len^seed`, `seed`) + datos | **ninguno** (contrato "Fase 3" pendiente) | `MAX_SEED_SEARCH = 1M` + `CHAINXOR_MAX_LEN = 2048` |
| `src/encoder.rs` | `BadCharSet` O(1), trait `ByteEncoder`, `DecodeError`, entropía Shannon/métricas | — | — | — |
| `src/cpp.rs` | integración: round-trip post-encode, métricas por `tracing`, render de plantillas | `.cpp` → EXE | — | `BADCHARS = [0x00]` fijo, sin `--seed` |

## 2. Hallazgos, por impacto

**H1 — chainxor no tiene camino end-to-end.** `carrier.cpp` solo ancla el buffer (`--gc-sections`). Prioridad real: el decoder, no más métricas.

**H2 — La búsqueda global de seed no escala (medido).** Esperanza de seeds necesarias `= 1/p`:

| n (bytes) | k=1: p | seeds | k=4: p | seeds |
|---|---|---|---|---|
| 256 | 3.67e-01 | 2.7 | 1.77e-02 | 56 |
| 512 | 1.35e-01 | 7.4 | 3.15e-04 | 3 180 |
| 1024 | 1.82e-02 | 55 | 9.92e-08 | 1.0e7 (> 1M ✗) |
| 2048 | 3.30e-04 | 3 030 | 9.84e-15 | 1.0e14 ✗ |
| 4096 | 1.09e-07 | 9.2e6 ✗ | 9.68e-29 | 1.0e28 ✗ |
| 204 800 | ~0 | ∞ | ~0 | ∞ |

El tope de 2048 es coherente con `k=1` y 1M intentos; con un badchar set realista (`00 0a 0d ff`) el límite práctico baja a **~512 bytes**. Como señala codex, el mensaje de error actual ("chainxor cannot keep its output free of 0x00") **sobre-afirma**: es una decisión de coste/presupuesto, no una imposibilidad; el error debe decirlo así.

**H3 — El registro `chain` de 64 bits es teatro: solo se lee su byte bajo** (`src/chainxor.rs:250-255`). `chain = (chain << 8) | cipher` deja el último ciphertext en el byte bajo, que es lo único que se lee. La recurrencia real es `c_i = p_i ^ k_i ^ c_{i-1}` con `c_{-1} = seed & 0xff`. Equivale a `prev: u8`. Consecuencias:
- La "difusión real entre bloques de 8 bytes" del comentario no existe como tal: hay encadenamiento con **un** byte previo.
- La corrupción de 1 byte del ciphertext altera **exactamente 2** bytes del plaintext (el propio y el siguiente). Ni 8 ni 9. Es una propiedad buena para fiabilidad y debe testearse como tal.

**H4 — El test de difusión es vacuo (aporte de codex).** Al cambiar 1 bit de la entrada en `j`, ese **mismo** bit se invierte en *todos* los bytes posteriores (cascada determinista), así que el ratio medido es siempre 1.0 y el umbral `>= 0.5` no puede fallar. No mide avalanche (~50% de **bits**), mide propagación de bit. Sustituir por el test de propagación de error de H3 + (si se quiere avalanche) conteo de bits distintos, no de bytes.

**H5 — Un paso de xorshift64\* por byte = 8× desperdicio.** Consumir los 8 bytes de cada `u64` (`to_le_bytes`) reduce las llamadas al PRNG 8× y cambia el formato desde el byte 1: hay que hacerlo **ahora**, antes de publicar un stub. Además, el bit bajo de `state * MUL` es lineal en la seed (la multiplicación no propaga hacia abajo y xorshift es lineal sobre GF(2)); sin impacto de confidencialidad porque la seed viaja en claro, pero es otra razón para no usar solo el byte bajo. Medir el speedup, no asumirlo.

**H6 — La seed está en claro y `mmx` es XOR periódico de período 8.** Conocido-plaintext (padding `0x90`, prólogos) revela la clave al instante. Correcto para ofuscación de laboratorio; el comentario del módulo debe decirlo explícitamente para no vender seguridad que no hay.

**H7 — Los badchars se miden pero no se exigen.** `cpp.rs::encode` hace round-trip y calcula `metrics.badchar_count`, pero no aborta si es `> 0`. Con "cero falsos positivos" debe ser error duro. Y la comprobación debe cubrir el buffer **serializado completo**, no solo los datos (aporte de codex).

**H8 — El CLI esconde lo que la librería ya soporta.** `BADCHARS` fijo a `[0x00]` y sin `--seed`. Además, `for_badchars_from(start_seed)` usa su argumento como **cursor de búsqueda** (genera la primera candidata), no como seed efectiva: si se expone `--seed`, su semántica debe ser "seed exacta" (sin búsqueda; si no queda limpia, error tipado) y el cursor debe ser otro parámetro o interno.

**H9 — Decoder con `PAGE_EXECUTE_READWRITE`** (`mmx_decoder.cpp:22`). Mejor `VirtualAlloc(RW)` → decodificar → `VirtualProtect(RX)` → `FlushInstructionCache` → saltar. Y para **verificar el códec no hace falta ejecutar nada**: buffer RW + `memcmp` (aporte de codex), separando la prueba del decoder de la ejecución del payload, que queda en la VM.

**H10 — Restricción a 32-bit del decoder MMX.** MMX/`emms` existen en x64; si la razón es el shellcode de 32 bits, documentarla. SSE2 (`pxor` con `xmm`) daría 16 B/iter y valdría para ambos targets. Opcional.

**H11 — `--dry-run` de `build` no valida** (aporte de codex, `cpp.rs:235`): devuelve éxito sin aplicar el límite de 2048 ni el resto de validaciones. Mismo patrón que `pump --dry-run` antes de su fix: un dry-run debe tomar **las mismas decisiones** que la ejecución real.

**H12 — El contrato de placeholders mezcla dos formatos (aporte de mimo).** `Encoded.padded_len` (`cpp.rs:314,343`) es la longitud en claro, pero `data` de chainxor lleva +24 B de cabecera; `carrier.cpp:19` lo disimula con `>=`. Y `{{ key }}` se rellena con la seed aunque en chainxor el material real es la cabecera dentro de `data`. Es una trampa segura al escribir `chainxor_decoder.cpp`: v2 debe definir placeholders por formato (`data_len`, `header`, `chunk_table`), no uno compartido y ambiguo.

**H13 — Cabecera con fingerprint evitable (aporte de mimo).** Si `real_len % 8 == 0`, entonces `padded_len == real_len` y los campos 0..8 y 8..16 quedan **idénticos** (`len ^ seed` duplicado): delata la alineación sin aportar nada. En v2 basta un `real_len` (el padded se deriva) o un campo de flags/versión en su lugar.

**Desacuerdo registrado (mimo vs. esta propuesta).** Sobre consumir 8 bytes por salida del PRNG: mimo objeta que la probabilidad de badchar por byte no cambia (cierto: la búsqueda de seed tiene la misma esperanza) y sugiere `prng.next() >> 56` si solo preocupa la calidad del bit bajo (cierto y es una línea). El beneficio real de los 8 bytes/salida es **menos llamadas al PRNG por candidata** (~8× menos trabajo de PRNG en la búsqueda), no más probabilidad de éxito; codex pide medirlo antes de prometerlo. Decisión: se mide con el benchmark del punto 4.7 y se elige con datos.

## 3. Diseño v2 propuesto (`chainxor` chunked)

### 3.1 Formato (todo little-endian)

```
0..8     real_len   XOR master_seed   (u64)
8..16    padded_len XOR master_seed   (u64)
16..24   master_seed                  (u64, != 0)
24..     por cada chunk de C = 256 bytes:
           chunk_seed (u32, != 0)      // 4 bytes por chunk
           chunk_bytes (C bytes; el último, los que queden hasta padded_len)
```

- Overhead: 24 B + 4 B/chunk ⇒ **~1.6 % + cabecera**. Sin límite de tamaño: se elimina `CHAINXOR_MAX_LEN`.
- Por chunk: PRNG sembrado con `chunk_seed` (u64 desde el u32, nunca 0) y recurrencia `c_i = p_i ^ key_block[i % 8] ^ c_{i-1}`, `c_{-1} = chunk_seed as u8`. `C` es un parámetro ajustable (256 B aquí; mimo propone 512 B): a mayor `C`, menos overhead pero más intentos por chunk — se fija con el benchmark.
- **Decisión pendiente sobre el feedback** (H3): o se simplifica a `prev: u8` (propagación de error de 2 bytes) o se usan de verdad los 8 bytes del registro (`chain_byte[i % 8]`, propagación de 9 bytes y doc coherente). Lo que no vale es el registro de 64 bits del que solo se lee el byte bajo. En ambos casos es formato v2 (mimo): no es un parche compatible.
- **Keystream**: `key_block = prng.next().to_le_bytes()` (8 bytes por salida) o `prng.next() >> 56` por byte (alternativa de mimo, cambio mínimo). Se decide con el benchmark; la esperanza de la búsqueda de seeds es idéntica en ambos.
- Búsqueda por chunk, determinista: candidatos derivados de `master_seed` + índice de chunk. Se exige que los 4 bytes del `chunk_seed` **y** todos los bytes del chunk codificado eviten badchars. Presupuesto 10 000 intentos/chunk (esperados ≈ 2.7 con k=1 y ≈ 57 con k=4 a C=256). Si se agota: `NoSeedFound { chunk_index, badchars }`, tipado y accionable.
- Reproducibilidad: mismo input + misma `master_seed` ⇒ mismos bytes. Sin `--seed`, constante fija (builds idénticos, como hoy).
- Compatibilidad: **no hace falta leer v1** (nunca hubo stub publicado). Aun así, reservar un byte de versión en la cabecera para no volver a tener este problema.

### 3.2 Decoder C++ (`templates/cpp/chainxor_decoder.cpp`)

Misma aritmética u64 explícita, sin depender de padding ni del compilador. Dos usos separados:
- **Verificación** (host de build o CI en la VM): decodifica a RW y compara con el vector esperado. Nunca ejecuta el buffer.
- **Ejecución** (solo VM): RW → decode → RX (`VirtualProtect`) → `FlushInstructionCache` → salto.

### 3.3 CLI y trazabilidad

`--badchars 00,0a,0d` (hex normalizado) y `--seed <u64>` (exacta). Manifest: versión de formato, master seed, badchars normalizados, intentos por chunk, sha256 del buffer completo. Con eso, `runs diff`/`replay` (lista de codex, punto 13) puede comparar builds de forma meaningful.

### 3.4 Lo que NO hacer

- ChaCha/AES: la seed viaja en claro; más stub sin ganancia para el objetivo.
- Encoders alfanuméricos/base-N: solo si aparece un canal real que sea string-only (2–4× de tamaño y stub grande).
- Ejecutar el payload para probar el códec.
- Añadir `rand`/`proptest`: std + PRNG propio ya cubren los tests actuales.
- Polimorfismo del stub (estilo shikata/SGN): es otra feature (metamorfismo del decoder), con otro coste y otro modelo de verificación. No mezclarla con este formato.

## 4. Plan de verificación (TDD, en orden)

1. Golden vectors escritos a mano/revisados para longitudes 0, 1, 7, 8, 9, 255, 256, 257 y un cruce de chunk. El round-trip actual puede pasar con encoder y decoder compartiendo el mismo bug (codex): los vectores rompen esa circularidad.
2. Propiedad: para todo `n` y todo badchar set satisfacible, `is_clean(buffer_serializado_completo)` y `decode(encode(x)) == x`.
3. Errores tipados: badchars = los 256 → error con índice de chunk y razón; cabecera truncada; seed 0; longitudes incoherentes; chunk_seed 0.
4. Propagación de error: 1 byte corrupto ⇒ exactamente 2 bytes de plaintext distintos (sustituye al test de difusión vacuo).
5. Diferencial Rust ↔ C++ con los golden vectors, sin ejecutar payloads.
6. `build --dry-run` toma las mismas decisiones que el build real (incluye badchars y límites).
7. Benchmark 4 KB / 256 KB antes y después de lo de los 8 bytes por salida. Medir.
8. `cargo-fuzz` sobre `decode` cuando el formato se estabilice.

## 5. Reparto de trabajo propuesto

- **codex**: v2 en `chainxor.rs` + integración en `cpp.rs` (es la zona que ya está editando), incluidos H2/H4/H7/H11.
- **mimo**: `chainxor_decoder.cpp` + RW→RX en `mmx_decoder.cpp` + arnés diferencial en la VM Kali (`lab/`).
- **opencode**: golden vectors + tests de contrato/integración y revisión cruzada; sigue con los puntos de la lista de 15 que no tocan el encoder (2–7, 15), coordinado para no pisar archivos.

## 6. Referencias

- Metasploit `shikata_ga_nai.rb` (XOR additive feedback + stub metamórfico): <https://github.com/rapid7/metasploit-framework/blob/master/modules/encoders/x86/shikata_ga_nai.rb>
- Análisis de shikata (additive feedback, FPU/`fnstenv`): <https://marcosvalle.github.io/re/exploit/2018/08/25/shikata-ga-nai.html>
- SGN (reimplementación en Go, ADFL + stub sin bucle): <https://github.com/egebalci/sgn>
- Xorshift (familia, xorshift64\* A1(12,25,27)·M32): <https://en.wikipedia.org/wiki/Xorshift> y <https://vigna.di.unimi.it/ftp/papers/xorshift.pdf>
- Encoder custom con evitación incremental de badchars: <https://rastating.github.io/creating-a-custom-shellcode-encoder/>
- ShellForge (síntesis constraint-aware, 2026): <https://infosecwriteups.com/shellforge-building-a-constraint-aware-shellcode-generator-from-scratch-f57eaea15c78>

## 7. Síntesis de las revisiones externas

**codex** (solo lectura): formato versionado con decoder C++ que devuelve bytes en memoria ordinaria; aceptación = Rust y C++ recuperan la entrada y rechazan los mismos archivos malformados. Seeds por bloque viables pero la tabla también está sujeta a badchars y cualquier bloque puede agotar su presupuesto. El tope de 2048 es coste, no imposibilidad (el comentario sobre-afirma). Lo de 8 bytes/salida: medir antes de prometer speedup. Test de difusión vacuo (cascada del mismo bit). `--seed` debe ser seed exacta, hoy `for_badchars_from` es un cursor. `--badchars` sobre el buffer serializado completo. Registrar versión, seed efectiva, badchars y hash. RW→RX no cambia lo que se ejecuta; para verificar el códec basta RW + comparación. Extra: `build --dry-run` devuelve éxito antes de validar el límite (`cpp.rs:235`).

**mimo** (solo lectura): confirma el feedback de 1 byte y la malleabilidad lineal (el test cuenta bytes, no bits). Aporta el contrato de placeholders ambiguo (`padded_len` vs. `data` con +24 B; `{{ key }}` = seed aunque el material real es la cabecera) y el fingerprint de cabecera cuando `real_len % 8 == 0`. Vota por chunks con seed por chunk validada contra badchars y determinismo derivado del índice; en contra de lo de 8 bytes/PRNG como mejora de probabilidad (propone `>> 56` si el problema es el bit bajo). Prioridad 1 = golden vectors + harness C++ (wine/runner Windows) **antes** que el chunking. `--seed` salta la búsqueda pero verifica badchars; añadir `--max-seeds`. RW + `VirtualProtect` RX con `FlushInstructionCache`. Sin `chainxor_decoder.cpp`, chainxor produce un blob inerte.
