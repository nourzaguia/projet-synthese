#include "common.h"
#include <stdio.h>

void printLine(const char *line)
{
    if (line != NULL)
    {
        fputs(line, stdout);
        fputc('\n', stdout);
    }
}
