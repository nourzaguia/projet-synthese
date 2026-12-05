#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32

BOOL M08_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M08_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    /*
     * Generate a fresh cryptographically secure 256-bit key.
     *
     * A real application that must decrypt the data later must store this key
     * securely, for example using DPAPI or an appropriately protected CNG key
     * store. It must not be embedded in source code or written to logs.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating encryption key");
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M08_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        printLine("Encryption failed");
    }

    /*
     * Ensure key material does not remain in this stack buffer.
     * SecureZeroMemory is used because the compiler will not optimize it away.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
