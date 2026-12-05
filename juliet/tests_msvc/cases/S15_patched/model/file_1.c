#include "common.h"
#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

void S15_entry(void)
{
    int data;
    NTSTATUS status;

    if (globalFive != 5)
    {
        return;
    }

    status = BCryptGenRandom(
        NULL,
        (PUCHAR)&data,
        (ULONG)sizeof(data),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (!BCRYPT_SUCCESS(status))
    {
        /* Random data was not generated, so do not use or print data. */
        return;
    }

    printIntLine(data);
}
