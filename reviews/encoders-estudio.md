# Estudio de encoders x86 clásicos de msfvenom

## `x86/shikata_ga_nai`
- **Mecanismo:** XOR polimórfico con feedback aditivo. El stub usa `fnstenv`/`fstenv` para obtener EIP (getPC), elige registros e instrucciones al azar, muta el propio decodificador y actualiza la clave en cada iteración.
- **Stub:** ~24–30 bytes; el payload codificado es original + stub.
- **Badchars:** elige opcodes/operandos para evitar los bytes prohibidos, aunque las instrucciones FPU siguen siendo reconocibles.
- **Debilidad:** el patrón `fnstenv` + lazo de decodificación es una firma estática detectable por AV/EDR.

## `x86/countdown`
- **Mecanismo:** un contador descendiente recorre el payload y aplica XOR byte a byte (o bloque a bloque) con una clave fija.
- **Stub:** ~15–20 bytes, muy pequeño.
- **Badchars:** se selecciona la clave y el registro contador para evitar conflictos.
- **Debilidad:** la estructura `mov contador, ...; loop; xor [...], clave` es una firma fija.

## `x86/jmp_call_additive`
- **Mecanismo:** `jmp/call/pop` para obtener la dirección del buffer; decodifica con XOR más feedback aditivo (la clave se modifica con el byte decodificado anterior).
- **Stub:** ~17–20 bytes.
- **Badchars:** la clave inicial se elige para que ni el stub ni los datos codificados contengan badchars.
- **Debilidad:** la secuencia `jmp $+x; call $+y; pop` es una firma estática.

## `x86/call4_dword_xor`
- **Mecanismo:** `call $+4` empuja en la pila una dirección que apunta a una clave XOR de 4 bytes incrustada justo después; el decodificador hace `pop` y descifra con XOR de dword.
- **Stub:** ~13–17 bytes.
- **Badchars:** la clave de 4 bytes debe evitar los badchars; el stub es compacto pero rígido.
- **Debilidad:** el patrón `call $+4; pop; xor [esi+...], key` es detectable.

## `x86/alpha_mixed`
- **Mecanismo:** motor Alpha2: convierte cada byte del shellcode en una secuencia de instrucciones cuyos opcodes son caracteres alfanuméricos imprimibles.
- **Stub:** ~600–1000 bytes, muy grande.
- **Badchars:** restringe la salida a `[A-Za-z0-9]`; puede requerir `BufferRegister`.
- **Debilidad:** tamaño enorme, lento, y el prólogo no alfanumérico para obtener la dirección es firma.

## `x86/xor_dynamic`
- **Mecanismo:** XOR con clave dinámica de longitud variable; el stub usa `call` para apilar un puntero al buffer y ajusta la clave según los badchars.
- **Stub:** variable, mayor que `countdown`/`call4`.
- **Badchars:** longitud y valor de la clave se ajustan para evitar bytes prohibidos.
- **Debilidad:** si algún byte del propio stub es badchar no hay forma de corregirlo; firma del stub.

## Qué debe mejorar un encoder moderno en Rust
1. **Determinismo testeable con semilla:** mismos `input + semilla` producen la misma salida, sin depender de `rand` global.
2. **Polimorfismo por semilla:** cambiar la semilla cambia todo el keystream y la cadena de difusión.
3. **Difusión real entre bloques:** alterar un byte del input debe propagarse a todos los bytes siguientes.
4. **Garantía de badchars verificable sin ejecutar:** búsqueda determinista de semilla que excluya badchars de datos y metadatos.
5. **Contrato de decoder mínimo documentado:** longitudes, endianness, padding y derivación de clave deben ser explícitos para que un stub x86 pueda implementarse sin adivinar.
