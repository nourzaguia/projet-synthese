#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32

void M05_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M05_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE] = {0};
    NTSTATUS status;

    /*
     * Generate a high-entropy, ephemeral AES-256 key.
     *
     * A production application that needs to decrypt the ciphertext later
     * should retrieve/store this key through an appropriate key-management
     * system rather than hard-coding it or printing it.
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

    M05_bUse(cryptoKey, (ULONG)sizeof(cryptoKey));

    /*
     * Ensure that the cleartext key does not remain in the stack buffer.
     * SecureZeroMemory is used so the operation is not optimized away.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
