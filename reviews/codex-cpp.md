**1. Cross-compilación con mingw-w64**

En macOS con Homebrew, `brew install mingw-w64`. En Debian/Ubuntu, `apt-get install g++-mingw-w64-x86-64` para x64 y `apt-get install g++-mingw-w64-i686` para x86. Usa el driver `g++` también al enlazar.

```sh
export SOURCE_DATE_EPOCH=1700000000
x86_64-w64-mingw32-g++ hello.cpp -o hello.exe \
  -Os -s -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -static-libgcc -static-libstdc++ -Wl,--no-insert-timestamp \
  "-ffile-prefix-map=$PWD=."
```

`-Os`, `-s` y `--gc-sections` reducen tamaño. `-static-libgcc -static-libstdc++` evitan distribuir esas dos DLL, aunque pueden **aumentar** el `.exe`. Con el modelo POSIX aún puede aparecer `libwinpthread-1.dll`. Para reproducibilidad byte a byte, fija compilador, binutils y dependencias, compila dos veces en directorios distintos y compara con `cmp`.

Para x86 usa `i686-w64-mingw32-g++` y bibliotecas de 32 bits. En Windows x64, `long` sigue midiendo 32 bits y un puntero mide 64. En x86 también importa que coincida la convención de llamada, especialmente al enlazar funciones `stdcall`.

**2. MSVC desde un proceso hijo**

Estos comandos usan sintaxis de `cmd.exe`. El primero enumera los `cl.exe` x64 de la instalación elegida. El segundo devuelve la raíz de esa instalación.

```bat
"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find "VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe"
"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
```

Desde Rust, guarda la segunda salida sin el salto de línea en la variable de entorno `VSROOT` del hijo. Lanza `%ComSpec%` con `.args(["/d", "/v:off", "/s", "/c"])` y pasa esta cadena fija mediante `std::os::windows::process::CommandExt::raw_arg`, incluidas las comillas exteriores. Usa `.current_dir(...)` para seleccionar el directorio de `hello.cpp`.

```bat
"call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /EHsc hello.cpp /Fehello.exe"
```

`vcvars64.bat` y `cl.exe` comparten el mismo entorno. Si hay varios toolsets, `vcvars64.bat` selecciona el predeterminado. Mantén los datos externos fuera de `raw_arg`.

**3. Verificación sin ejecutar**

```sh
llvm-readobj --file-headers --coff-imports hello.exe
# Alternativa GNU
x86_64-w64-mingw32-objdump -f -p hello.exe
```

Comprueba `MZ` en el offset 0. El entero little-endian de 32 bits en `0x3c` debe apuntar dentro del archivo a `PE\0\0`. Verifica además la pareja `Machine`/`Magic`: `0x8664`/`0x20b` para x64 y `0x014c`/`0x10b` para x86.

**Ningún import concreto demuestra corrupción.** `libstdc++-6.dll` indica una dependencia dinámica inesperada si exigiste `-static-libstdc++`. Un descriptor truncado o una RVA de nombre de DLL que no corresponde a datos del archivo sí indica una tabla de imports malformada.

**4. CI mínimo con un cross-build real** (`.github/workflows/windows-cross.yml`)

```yaml
name: windows-cross
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    container: debian:bookworm-slim
    steps:
      - uses: actions/checkout@v4
      - run: |
          apt-get update
          apt-get install -y --no-install-recommends g++-mingw-w64-x86-64
          x86_64-w64-mingw32-g++ -Os hello.cpp -o hello.exe
          x86_64-w64-mingw32-objdump -f hello.exe | grep -F 'file format pei-x86-64'
```

**5. Tres errores frecuentes con `std::process::Command`**

1. **Juntar ejecutable y flags.** Usa `Command::new(compiler).arg(&source).arg("-o").arg(&output)`. Pasa cada ruta como `Path` u `OsStr`, incluso si tiene espacios.
2. **Preparar MSVC en un hijo y compilar en otro.** Ejecuta ambos pasos en el mismo `cmd.exe`, como arriba. El proceso padre no hereda los cambios de `PATH`, `INCLUDE` y `LIB`.
3. **Confundir `output()?` con compilación exitosa.** Comprueba `output.status.success()` y conserva `stdout` y `stderr` si falla. MSVC también emite diagnósticos por `stdout`.

Sin ejecución local, como pediste. El CI supone un `hello.cpp` en la raíz y comprueba arquitectura. Para verificar reproducibilidad en CI, fija también el digest de la imagen y las versiones de los paquetes.
-w64-i686
          echo 'int main() { return 0; }' > main.cpp
          for arch in x86_64 i686; do
            target="$arch-w64-mingw32"
            "$target-g++" main.cpp -o "$arch.exe"
            format=pei-i386
            [ "$arch" != x86_64 ] || format=pei-x86-64
            "$target-objdump" -f "$arch.exe" | grep -F "file format $format"
          done
```

### 5. Tres fallos frecuentes con `std::process::Command`

1. **Pasar toda la línea a `new()`**. Pasa solo el ejecutable. Usa un `.arg()` por argumento y entrega las rutas como `Path`, incluso si contienen espacios. [Rust `Command`](https://doc.rust-lang.org/std/process/struct.Command.html#method.arg)
2. **Ejecutar `vcvars64.bat` y `cl.exe` en hijos separados**. Usa el `.cmd` del punto 2. El entorno modificado por el primer hijo termina con él. [MSVC](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line)
3. **Tomar `output()?` como éxito del compilador**. Comprueba `output.status.success()` antes de aceptar el `.exe` y conserva `stdout` y `stderr`. MSVC también emite diagnósticos por `stdout`. [Rust `Output`](https://doc.rust-lang.org/std/process/struct.Output.html)

Verifiqué la documentación. La ejecución de MSVC y del workflow queda pendiente. El CI mostrado comprueba el toolchain con un `main.cpp` mínimo.
