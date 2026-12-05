#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M09_bUse(char * cryptoKey);
void M09_entry()
{
    char * cryptoKey;
    void (*funcPtr) (char *) = M09_bUse;
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    funcPtr(cryptoKey);
}
