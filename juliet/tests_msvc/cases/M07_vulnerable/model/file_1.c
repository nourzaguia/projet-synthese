#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

BOOL M07_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M07_entry(void)
{
    BYTE cryptoKey[32] = { 0 }; /* 256-bit AES key */
    NTSTATUS status;

    /*
     * For a real application requiring later decryption, this key must be
     * loaded from and stored in an appropriate protected key store.
     *
     * This self-contained example creates an ephemeral random key rather than
     * embedding a key or password in the executable.
     */
    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        (ULONG)sizeof(cryptoKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        fprintf(
            stderr,
            "BCryptGenRandom failed: 0x%08lX\n",
            (unsigned long)status);

        SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
        return;
    }

    if (!M07_bUse(cryptoKey, (ULONG)sizeof(cryptoKey)))
    {
        fprintf(stderr, "Encryption failed\n");
    }

    /*
     * SecureZeroMemory is used instead of memset because the compiler must
     * not optimize away the erasure of sensitive key material.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
}
