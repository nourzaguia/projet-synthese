#include "common.h"
extern int M01_xGlobal;
char * M01_xLoad(char * cryptoKey)
{
    if(M01_xGlobal)
    {
        {
            size_t cryptoKeyLen = strlen(cryptoKey);
            if(100-cryptoKeyLen > 1)
            {
                if (fgets(cryptoKey+cryptoKeyLen, (int)(100-cryptoKeyLen), stdin) == NULL)
                {
                    printLine("fgets() failed");
                    cryptoKey[cryptoKeyLen] = '\0';
                }
                cryptoKeyLen = strlen(cryptoKey);
                if (cryptoKeyLen > 0)
                {
                    cryptoKey[cryptoKeyLen-1] = '\0';
                }
            }
        }
    }
    return cryptoKey;
}
