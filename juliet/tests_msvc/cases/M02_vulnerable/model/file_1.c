#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32

BOOL M02_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M02_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    /*
     * Generate a high-entropy key rather than embedding a password or key
     * in the source code or executable.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating cryptographic key");
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M02_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        printLine("Encryption failed");
    }

    /*
     * SecureZeroMemory is used instead of memset so that the compiler
     * cannot optimize away the clearing of the key.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
