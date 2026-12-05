#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

BOOL M04_cUse(BYTE *cryptoKey, ULONG cryptoKeyLen);

BOOL M04_bUse(BYTE *cryptoKey, ULONG cryptoKeyLen)
{
    if (cryptoKey == NULL || cryptoKeyLen != 32)
    {
        printLine("Invalid AES-256 key");
        return FALSE;
    }

    return M04_cUse(cryptoKey, cryptoKeyLen);
}
