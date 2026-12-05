#include "common.h"

#include <stdio.h>

void printLine(const char *message)
{
    if (message != NULL)
    {
        puts(message);
    }
}

void printBytesLine(const unsigned char *data, size_t length)
{
    size_t i;

    if (data == NULL)
    {
        printLine("(null)");
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", data[i]);
    }

    putchar('\n');
}
