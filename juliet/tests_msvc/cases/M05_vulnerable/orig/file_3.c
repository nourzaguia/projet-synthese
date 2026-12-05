#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M05_dUse(char * cryptoKey);
void M05_cUse(char * cryptoKey)
{
    M05_dUse(cryptoKey);
}
