#include "common.h"

#include <windows.h>

void M05_eUse(const BYTE *cryptoKey, ULONG cryptoKeyLength);

void M05_dUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    if (cryptoKey == NULL || cryptoKeyLength == 0)
    {
        printLine("Invalid encryption key");
        return;
    }

    M05_eUse(cryptoKey, cryptoKeyLength);
}
