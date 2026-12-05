#include "common.h"
#define KEY_TEXT "abc123XYZ"
extern int M01_xGlobal;
char * M01_xLoad(char * cryptoKey)
{
    if(M01_xGlobal)
    {
        strcpy(cryptoKey, KEY_TEXT);
    }
    return cryptoKey;
}
