#include "common.h"

#include <stdio.h>

void printBytesLine(const BYTE *data, DWORD length)
{
    DWORD i;

    if (data == NULL)
    {
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", data[i]);
    }

    putchar('\n');
}
