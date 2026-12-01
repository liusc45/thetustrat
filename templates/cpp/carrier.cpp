// Authorized security laboratory use only. Carrier skeleton for x86/x64 Windows.
// It only embeds the buffer: nothing here decodes or runs it.

#include <windows.h>

#include <cstddef>

namespace {
constexpr std::size_t kRealLen = {{ real_len }};
constexpr std::size_t kPaddedLen = {{ padded_len }};
constexpr unsigned char kKey[8] = { {{ key }} };
constexpr unsigned char kData[] = { {{ data }} };
}

int main() {
    static_assert(kRealLen <= kPaddedLen, "invalid shellcode lengths");
    static_assert(sizeof(kKey) == 8, "key must be one qword");
    // chainxor prepends a 24-byte header to kData; mmx and plain embed the padded bytes only.
    static_assert(sizeof(kData) >= kPaddedLen, "data shorter than the padded length");
    // Volatile reads keep kData/kKey in the image: --gc-sections drops unreferenced constants.
    volatile const unsigned char* bytes = kData;
    volatile const unsigned char* key = kKey;
    // TODO(laboratorio): integración con decoder. Este carrier solo ancla el buffer;
    // TODO(laboratorio): la decodificación en memoria y la transferencia de control al shellcode
    // TODO(laboratorio): se cierran en el pase de laboratorio (VM autorizada), nunca en el host de build.
    (void)bytes[kPaddedLen - 1];
    (void)key[kRealLen % 8];
    return 0;
}
