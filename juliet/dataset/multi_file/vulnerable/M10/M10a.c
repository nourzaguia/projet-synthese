#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M10_bUse(char * cryptoKeyArray[]);
void M10_entry()
{
    char * cryptoKey;
    char * cryptoKeyArray[5];
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    cryptoKeyArray[2] = cryptoKey;
    M10_bUse(cryptoKeyArray);
}
