#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32

BOOL M10_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M10_entry(void)
{
    BYTE cryptoKey[AES_256_KEY_SIZE];
    NTSTATUS status;

    /*
     * Generate an ephemeral, cryptographically random AES-256 key.
     *
     * In an application that needs to decrypt the data later, this key
     * should instead be loaded from or stored in a secure key store, such
     * as a CNG key provider, DPAPI-protected storage, or an HSM.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        fprintf(
            stderr,
            "BCryptGenRandom failed: 0x%08lX\n",
            (unsigned long)status);

        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M10_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        fprintf(stderr, "Encryption failed\n");
    }

    /*
     * Remove the plaintext key from this stack buffer when it is no
     * longer needed.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
