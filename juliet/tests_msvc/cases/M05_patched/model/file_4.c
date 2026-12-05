#include "common.h"

void M05_eUse(char *cryptoKey);

void M05_dUse(char *cryptoKey)
{
    M05_eUse(cryptoKey);
}
