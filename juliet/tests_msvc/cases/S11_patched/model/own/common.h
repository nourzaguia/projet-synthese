#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>

#define GLOBAL_CONST_TRUE 1

static void printLine(const char *line)
{
    if (line != NULL)
    {
        puts(line);
    }
}

#endif
