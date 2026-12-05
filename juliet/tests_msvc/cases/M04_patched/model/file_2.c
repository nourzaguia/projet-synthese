#include "common.h"

void M04_cUse(const char *cryptoKey);

void M04_bUse(const char *cryptoKey)
{
    if (cryptoKey == NULL)
    {
        printLine("Invalid encryption passphrase");
        return;
    }

    M04_cUse(cryptoKey);
}
