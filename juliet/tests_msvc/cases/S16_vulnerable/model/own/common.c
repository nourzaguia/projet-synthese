#include "common.h"

#include <stdio.h>

void printLine(const char *message)
{
    if (message != NULL)
    {
        puts(message);
    }
}

void printBytesLine(const BYTE *bytes, size_t length)
{
    size_t i;

    if (bytes == NULL && length != 0)
    {
        printLine("(null)");
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", (unsigned int)bytes[i]);

        if (i + 1 != length)
        {
            putchar(' ');
        }
    }

    putchar('\n');
}
