#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>

#define GLOBAL_CONST_TRUE 1

static void printLine(const char *line)
{
    if (line != NULL)
    {
        fputs(line, stdout);
    }

    fputc('\n', stdout);
}

#endif
