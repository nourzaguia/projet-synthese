#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32

BOOL M09_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M09_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    /*
     * Generate a cryptographically secure, high-entropy AES-256 key.
     *
     * If the key must survive beyond this operation, it should instead be
     * loaded from or stored in an appropriate protected key store, such as
     * a CNG key storage provider. It must not be embedded in source code.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating the encryption key");
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M09_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        printLine("Encryption failed");
    }

    /*
     * Remove the raw key from this stack frame as soon as it is no longer
     * needed. SecureZeroMemory is used so that the compiler does not remove
     * the clearing operation as an optimization.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
