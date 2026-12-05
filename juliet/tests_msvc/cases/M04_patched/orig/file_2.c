#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M04_cUse(char * cryptoKey);
void M04_bUse(char * cryptoKey)
{
    M04_cUse(cryptoKey);
}
