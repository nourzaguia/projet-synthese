#include "common.h"

#include <stdio.h>

void printLine(const char *message)
{
    if (message != NULL)
    {
        puts(message);
    }
}

void printBytesLine(const unsigned char *bytes, size_t length)
{
    size_t i;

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
