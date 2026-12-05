#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
char * M06_bLoad(char * cryptoKey)
{
    strcpy(cryptoKey, KEY_TEXT);
    return cryptoKey;
}
