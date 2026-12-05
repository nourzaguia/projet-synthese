// ===== file_1.c =====
#include "common.h"
#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

void S15_entry(void)
{
    if (globalFive == 5)
    {
        int data;

        if (BCryptGenRandom(
                NULL,
                (PUCHAR)&data,
                (ULONG)sizeof(data),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        {
            printIntLine(data);
        }
    }
}
