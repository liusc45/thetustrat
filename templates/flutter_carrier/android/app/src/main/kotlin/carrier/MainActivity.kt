package {{ package }}

import io.flutter.embedding.android.FlutterActivity

// TODO(fase 2b): shim de carga del artefacto
// Contrato:
//  1. MethodChannel fijo "thetustrat/loader"; el metodo "status" devuelve "ok".
//  2. El JAR del payload es el asset "assets/payload/<stage>.jar".
//  3. Extraer "classes.dex" del JAR a un fichero temporal.
//  4. API 34+: escribir el dex como solo lectura antes de cargarlo (W^X).
//  5. Cargarlo con DexClassLoader en un classloader aislado del de la app.
class MainActivity : FlutterActivity()
