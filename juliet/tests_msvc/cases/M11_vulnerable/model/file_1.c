#include "common.h"
#include "m11_crypto.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

void M11_entry(void)
{
    BYTE cryptoKey[M11_AES_KEY_SIZE];
    M11_67_structType myStruct;
    NTSTATUS status;

    ZeroMemory(cryptoKey, sizeof(cryptoKey));

    /*
     * Generate a full-entropy AES-256 key at runtime. This avoids embedding
     * key material or a password in the executable.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error generating the encryption key");
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    myStruct.structFirst = cryptoKey;
    myStruct.structFirstLength = (ULONG)sizeof(cryptoKey);

    if (!M11_bUse(&myStruct))
    {
        printLine("Encryption failed");
    }

    /*
     * SecureZeroMemory is used instead of memset so that the compiler does
     * not optimize away the erasure.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
