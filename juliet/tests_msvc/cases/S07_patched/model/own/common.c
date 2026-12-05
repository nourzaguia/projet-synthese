#include "common.h"

void printLine(const char *text)
{
    if (text != NULL)
    {
        fputs(text, stdout);
    }

    fputc('\n', stdout);
}
