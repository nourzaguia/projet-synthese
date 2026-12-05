#include "common.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "bcrypt.lib")

static int staticFive = 5;

void S14_entry(void)
{
    if (staticFive == 5)
    {
        int data;

        NTSTATUS status = BCryptGenRandom(
            NULL,
            (PUCHAR)&data,
            (ULONG)sizeof(data),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG
        );

        if (!BCRYPT_SUCCESS(status))
        {
            fprintf(stderr, "BCryptGenRandom failed (status 0x%08lX)\n",
                    (unsigned long)status);
            return;
        }

        printIntLine(data);
    }
}
