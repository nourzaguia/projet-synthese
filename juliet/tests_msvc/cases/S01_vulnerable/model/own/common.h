#ifndef COMMON_H
#define COMMON_H

#include <windows.h>
#include <stddef.h>

void printLine(const char *message);
void printBytesLine(const BYTE *data, size_t length);
void printLabelledBytes(
    const char *label,
    const BYTE *data,
    size_t length
);

#endif
