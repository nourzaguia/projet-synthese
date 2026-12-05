#include "common.h"

#include <stdio.h>

void printBytesLine(const unsigned char *data, size_t length)
{
    size_t i;

    if (data == NULL && length != 0)
    {
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", data[i]);
    }

    putchar('\n');
}
