#include "common.h"

#include <stdio.h>

void printLine(const char *text)
{
    if (text != NULL)
    {
        puts(text);
    }
}

void printBytesLine(const BYTE *bytes, DWORD length)
{
    DWORD i;

    if (bytes == NULL)
    {
        printLine("(null)");
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", (unsigned int)bytes[i]);

        if (i + 1U < length)
        {
            putchar(' ');
        }
    }

    putchar('\n');
}
