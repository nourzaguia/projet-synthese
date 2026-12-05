#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
void M08_bUse(void * cryptoKeyVoidPtr);
void M08_entry()
{
    char * cryptoKey;
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    M08_bUse(&cryptoKey);
}
