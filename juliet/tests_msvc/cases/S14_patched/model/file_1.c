// ===== file_1.c =====
#include "common.h"
#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

void S14_entry(void)
{
    int data;

    NTSTATUS status = BCryptGenRandom(
        NULL,
        (PUCHAR)&data,
        (ULONG)sizeof(data),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        /* Do not use data or terminate the entire process on failure. */
        return;
    }

    printIntLine(data);
}
