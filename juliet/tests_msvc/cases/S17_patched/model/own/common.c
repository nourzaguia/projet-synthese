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
    size_t index;

    if (data == NULL && length != 0U)
    {
        printLine("printBytesLine received an invalid buffer");
        return;
    }

    for (index = 0U; index < length; ++index)
    {
        (void)printf("%02X", (unsigned int)data[index]);
    }

    (void)putchar('\n');
}
