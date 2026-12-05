#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

/*
 * Generates an ephemeral cryptographically random AES key.
 *
 * For persistent encryption, replace this implementation with retrieval from
 * an appropriately protected key store. Do not replace it with a hard-coded
 * key, an ordinary configuration-file value, or a low-entropy password.
 */
BOOL M06_bLoad(BYTE *cryptoKey, DWORD cryptoKeySize)
{
    NTSTATUS status;

    if (cryptoKey == NULL || cryptoKeySize != 32U)
    {
        return FALSE;
    }

    status = BCryptGenRandom(
        NULL,
        cryptoKey,
        cryptoKeySize,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status != 0)
    {
        SecureZeroMemory(cryptoKey, cryptoKeySize);
        return FALSE;
    }

    return TRUE;
}
