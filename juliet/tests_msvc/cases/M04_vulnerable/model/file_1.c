#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

BOOL M04_bUse(BYTE *cryptoKey, ULONG cryptoKeyLen);

void M04_entry(void)
{
    BYTE cryptoKey[32]; /* 256-bit AES key */
    NTSTATUS status;

    /*
     * Generate the key using the operating system CSPRNG rather than
     * embedding a password or key in the source code.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        printLine("Error generating cryptographic key");
        return;
    }

    if (!M04_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        printLine("Encryption failed");
    }

    /*
     * Ensure that the raw key is not left in stack memory after use.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
