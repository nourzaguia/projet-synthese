#include "common.h"

#include <stdio.h>

int printBytesLine(const unsigned char *data, size_t length)
{
    size_t i;

    if (data == NULL && length != 0)
    {
        return 0;
    }

    for (i = 0; i < length; ++i)
    {
        if (fprintf(stdout, "%02X", data[i]) < 0)
        {
            return 0;
        }
    }

    if (fputc('\n', stdout) == EOF)
    {
        return 0;
    }

    return fflush(stdout) == 0;
}
