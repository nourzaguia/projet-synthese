#include "common.h"

#include <stdio.h>

void printLine(const char *message)
{
    if (message != NULL)
    {
        (void)fprintf(stderr, "%s\n", message);
    }
}

void printBytesLine(const BYTE *data, size_t length)
{
    size_t i;

    if (data == NULL)
    {
        printLine("No data to print");
        return;
    }

    for (i = 0; i < length; ++i)
    {
        (void)printf("%02X", (unsigned int)data[i]);

        if (i + 1U < length)
        {
            (void)putchar(' ');
        }
    }

    (void)putchar('\n');
}
