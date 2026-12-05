#include "common.h"
#define KEY_TEXT "abc123XYZ"
#include <windows.h>
#include <wincrypt.h>
#pragma comment (lib, "Advapi32")
typedef struct _M11_67_structType
{
    char * structFirst;
} M11_67_structType;
void M11_bUse(M11_67_structType myStruct);
void M11_entry()
{
    char * cryptoKey;
    M11_67_structType myStruct;
    char cryptoKeyBuffer[100] = "";
    cryptoKey = cryptoKeyBuffer;
    strcpy(cryptoKey, KEY_TEXT);
    myStruct.structFirst = cryptoKey;
    M11_bUse(myStruct);
}
