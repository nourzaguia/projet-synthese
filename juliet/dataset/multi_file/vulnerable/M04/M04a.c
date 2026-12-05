#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M04_bUse(char * cryptoKey);
void M04_entry()
{
    char * cryptoKey;
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    M04_bUse(cryptoKey);
}
