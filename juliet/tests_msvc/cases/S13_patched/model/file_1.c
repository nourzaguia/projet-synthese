// ===== file_1.c =====
#include "common.h"
#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")

void S13_entry()
{
    {
        HCRYPTPROV hCryptProv;
        int data;

        if (!CryptAcquireContextW(&hCryptProv, 0, 0, PROV_RSA_FULL, 0))
        {
            exit(1);
        }

        if (!CryptGenRandom(hCryptProv, sizeof(data), (BYTE *)&data))
        {
            CryptReleaseContext(hCryptProv, 0);
            exit(1);
        }

        if (hCryptProv)
        {
            CryptReleaseContext(hCryptProv, 0);
        }

        printIntLine(data);
    }
}
