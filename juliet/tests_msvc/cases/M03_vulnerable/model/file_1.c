#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32

BOOL M03_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M03_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));

    /*
     * Generate a cryptographically secure, random 256-bit key.
     *
     * In a real application, the key may instead come from a protected key
     * store, HSM, credential manager, or a password-based KDF with a random
     * salt and suitable work factor.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        printLine("Error generating encryption key");
        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M03_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        printLine("Encryption failed");
    }

    /*
     * Remove the raw key from this stack frame after the encryption function
     * has finished using it.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
