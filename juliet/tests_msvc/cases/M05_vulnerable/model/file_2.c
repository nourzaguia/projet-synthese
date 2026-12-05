#include "common.h"

#include <windows.h>

void M05_cUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M05_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    if (cryptoKey == NULL || cryptoKeyLength == 0)
    {
        printLine("Invalid encryption key");
        return;
    }

    M05_cUse(cryptoKey, cryptoKeyLength);
}
