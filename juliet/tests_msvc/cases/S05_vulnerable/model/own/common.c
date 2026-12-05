#include "common.h"

#include <stdio.h>

void printBytesLine(const BYTE *data, size_t length)
{
    size_t i;

    if (data == NULL)
    {
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    putchar('\n');
}
