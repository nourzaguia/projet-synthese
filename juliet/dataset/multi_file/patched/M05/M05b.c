#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M05_cUse(char * cryptoKey);
void M05_bUse(char * cryptoKey)
{
    M05_cUse(cryptoKey);
}
