#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

BOOL M01_xLoad(BYTE *keyBuffer, ULONG keyBufferLength)
{
    NTSTATUS status;

    if (keyBuffer == NULL || keyBufferLength == 0)
    {
        return FALSE;
    }

    /*
     * Generate key material with the operating system's cryptographically
     * secure random-number generator. No secret is embedded in the binary.
     */
    status = BCryptGenRandom(
        NULL,
        keyBuffer,
        keyBufferLength,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        SecureZeroMemory(keyBuffer, keyBufferLength);
        return FALSE;
    }

    return TRUE;
}
