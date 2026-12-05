#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M03_bUse(char * cryptoKey);
void M03_entry()
{
    char * cryptoKey;
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    M03_bUse(cryptoKey);
}
