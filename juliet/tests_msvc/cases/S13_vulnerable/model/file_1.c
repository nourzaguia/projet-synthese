// ===== file_1.c =====
#include "common.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <limits.h>

#pragma comment(lib, "bcrypt.lib")

void S13_entry(void)
{
    uint32_t randomValue = 0;

    NTSTATUS status = BCryptGenRandom(
        NULL,
        (PUCHAR)&randomValue,
        (ULONG)sizeof(randomValue),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (status < 0)
    {
        /* Do not use or print an uninitialized/predictable fallback value. */
        return;
    }

    /* Produce a nonnegative int while retaining uniform randomness. */
    int data = (int)(randomValue & (uint32_t)INT_MAX);
    printIntLine(data);
}
