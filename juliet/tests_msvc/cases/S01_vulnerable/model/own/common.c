#include "common.h"

#include <stdio.h>

void printLine(const char *message)
{
    if (message != NULL)
    {
        puts(message);
    }
}

void printBytesLine(const BYTE *data, size_t length)
{
    size_t i;

    if (data == NULL && length != 0)
    {
        printLine("(null)");
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    putchar('\n');
}

void printLabelledBytes(
    const char *label,
    const BYTE *data,
    size_t length)
{
    if (label != NULL)
    {
        printf("%s: ", label);
    }

    printBytesLine(data, length);
}
