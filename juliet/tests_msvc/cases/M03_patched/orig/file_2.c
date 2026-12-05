#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M03_cUse(char * cryptoKey);
void M03_bUse(char * cryptoKey)
{
    M03_cUse(cryptoKey);
}
