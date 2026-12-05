#include "common.h"

void M03_cUse(const char *cryptoKey);

void M03_bUse(const char *cryptoKey)
{
    if (cryptoKey == NULL)
    {
        printLine("Invalid encryption passphrase");
        return;
    }

    M03_cUse(cryptoKey);
}
