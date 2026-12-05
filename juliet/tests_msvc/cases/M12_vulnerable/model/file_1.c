#include "common.h"

#include <bcrypt.h>
#include <windows.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32U

void M12_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    /*
     * Generate a full-entropy AES-256 key instead of embedding a password or
     * key in the executable.
     *
     * A persistent application should instead obtain its key from a secure
     * key store, such as a CNG key provider, DPAPI-protected storage, or a
     * hardware-backed key-management system.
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

    if (!M12_bUse(cryptoKey))
    {
        printLine("Encryption failed");
    }

    /*
     * Do not leave the raw key in stack memory after it is no longer needed.
     * SecureZeroMemory is designed not to be optimized away.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
