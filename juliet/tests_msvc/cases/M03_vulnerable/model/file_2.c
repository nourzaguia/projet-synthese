#include "common.h"

#include <windows.h>

BOOL M03_cUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

BOOL M03_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    if (cryptoKey == NULL || cryptoKeyLength == 0)
    {
        printLine("Invalid encryption key");
        return FALSE;
    }

    return M03_cUse(cryptoKey, cryptoKeyLength);
}
